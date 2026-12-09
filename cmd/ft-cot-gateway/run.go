package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattronix/ft-cot-gateway/internal/config"
	"github.com/mattronix/ft-cot-gateway/internal/cot"
	"github.com/mattronix/ft-cot-gateway/internal/fttak"
	"github.com/mattronix/ft-cot-gateway/internal/logbuf"
	"github.com/mattronix/ft-cot-gateway/internal/meshtastic"
	"github.com/mattronix/ft-cot-gateway/internal/selfupdate"
)

// gateway owns the full runtime: remote-config polling, heartbeats, and the
// Meshtastic connect/translate/forward loop.
type gateway struct {
	local   *config.Local
	client  *fttak.Client
	logBuf  *logbuf.Buffer
	version string
	host    string
	dryRun  bool

	mu     sync.RWMutex
	remote config.Remote

	connMu    sync.Mutex
	mesh      *meshtastic.Client
	connected bool
	lastError string

	// Self-update bookkeeping (guarded by connMu, reported via heartbeat).
	updateStatus      string
	lastUpdateVersion string
	lastUpdateAt      time.Time

	reconnect chan struct{}

	// Channel PSKs downloaded from FrostTak, cached across radio reconnects so
	// a newly connected client can immediately open frames its own channel
	// list does not cover. keyRefresh coalesces unknown-key callbacks (one
	// pending fetch at a time) and lastKeyFetch rate-limits them.
	keyMu        sync.Mutex
	serverKeys   []meshtastic.ServerChannel
	lastKeyFetch time.Time
	keyRefresh   chan struct{}

	// pendingAck correlates a mesh packet id (returned by SendText) to the
	// FrostTak queue item id it carried, so a later ROUTING ACK/NAK can be
	// reported as delivery proof for the right message. Entries self-expire
	// (acks for broadcasts aren't guaranteed) so the map can't grow unbounded.
	ackMu      sync.Mutex
	pendingAck map[uint32]pendingAck
}

type pendingAck struct {
	itemID string
	at     time.Time
}

// ackTTL bounds how long we wait for a radio ACK before forgetting the mapping
// (the message stays "delivered" server-side, just never upgraded to "acked").
const ackTTL = 2 * time.Minute

func (g *gateway) registerAck(packetID uint32, itemID string) {
	g.ackMu.Lock()
	defer g.ackMu.Unlock()
	now := time.Now()
	for id, e := range g.pendingAck {
		if now.Sub(e.at) > ackTTL {
			delete(g.pendingAck, id)
		}
	}
	g.pendingAck[packetID] = pendingAck{itemID: itemID, at: now}
}

func (g *gateway) resolveAck(packetID uint32) (string, bool) {
	g.ackMu.Lock()
	defer g.ackMu.Unlock()
	e, ok := g.pendingAck[packetID]
	if ok {
		delete(g.pendingAck, packetID)
	}
	return e.itemID, ok
}

func newGateway(local *config.Local, version string, dryRun bool, logBuf *logbuf.Buffer) *gateway {
	host, _ := os.Hostname()
	if host == "" {
		host = local.GatewayID
	}
	return &gateway{
		local:      local,
		client:     fttak.New(local.Server, local.APIKey, version),
		logBuf:     logBuf,
		version:    version,
		host:       host,
		dryRun:     dryRun,
		remote:     config.Defaults(),
		reconnect:  make(chan struct{}, 1),
		keyRefresh: make(chan struct{}, 1),
		pendingAck: make(map[uint32]pendingAck),
	}
}

func (g *gateway) getRemote() config.Remote {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.remote
}

func (g *gateway) setRemote(r config.Remote) {
	g.mu.Lock()
	g.remote = r
	g.mu.Unlock()
}

// Run starts the gateway and blocks until ctx is cancelled.
func (g *gateway) Run(ctx context.Context) error {
	// Fetch initial remote config (best-effort). Refresh/restart flags are moot
	// here — we just started, so a fresh handshake happens anyway and a
	// restart would just loop.
	if poll, err := g.client.GetConfig(ctx); err != nil {
		log.Printf("config: initial fetch failed, using defaults: %v", err)
	} else {
		g.setRemote(poll.Config)
		log.Printf("config: loaded (found=%v) connection=%s device=%s", poll.Found, poll.Config.Connection, deviceDesc(poll.Config))
		g.maybeSelfUpdate(ctx, poll.Update) // may replace the binary and exit
	}

	if !g.dryRun {
		if err := g.registerWithRetry(ctx); err != nil {
			return err
		}
		go g.configPollLoop(ctx)
		go g.heartbeatLoop(ctx)
		go g.logPushLoop(ctx)
		go g.chatPollLoop(ctx)
		go g.redistributeLoop(ctx)
		go g.meshKeyLoop(ctx)
	}

	g.meshLoop(ctx)
	return ctx.Err()
}

// logPushLoop streams buffered daemon logs to FrostTak every few seconds so the
// admin "gateway logs" viewer stays live. Best-effort: a failed push drops that
// window rather than blocking or spamming the log (which would feed back in).
func (g *gateway) logPushLoop(ctx context.Context) {
	for {
		if !sleepCtx(ctx, 8*time.Second) {
			return
		}
		data := g.logBuf.Take()
		if len(data) == 0 {
			continue
		}
		_ = g.client.PushLogs(ctx, data)
	}
}

// chatPollLoop polls FrostTak's durable per-gateway chat queue and relays
// each pending message onto the mesh's configured TX channel, acking only the
// ones actually sent. A message the radio can't take right now (disconnected,
// or the mesh send call itself fails) is simply left un-acked — it stays
// queued server-side and is redelivered on the next poll, so "the radio was
// offline for ten minutes" no longer means "those messages are gone".
func (g *gateway) chatPollLoop(ctx context.Context) {
	for {
		interval := time.Duration(g.getRemote().HeartbeatSeconds) * time.Second
		if interval <= 0 {
			interval = 30 * time.Second
		}
		if !sleepCtx(ctx, interval) {
			return
		}
		r := g.getRemote()
		if !r.ChatEnabled {
			continue
		}

		msgs, err := g.client.PollChat(ctx)
		if err != nil {
			log.Printf("chat: poll failed: %v", err)
			continue
		}
		if len(msgs) == 0 {
			continue
		}

		g.connMu.Lock()
		mesh := g.mesh
		connected := g.connected
		g.connMu.Unlock()

		sent := make([]string, 0, len(msgs))
		for _, m := range msgs {
			text := fmt.Sprintf("%s: %s", m.SenderCallsign, m.Text)
			if !connected || mesh == nil {
				log.Printf("chat: FrostTak->mesh: %s — radio not connected, leaving queued", text)
				continue
			}
			log.Printf("chat: FrostTak->mesh: %s (channel=%d)", text, m.Index)
			packetID, err := mesh.SendText(m.Index, text)
			if err != nil {
				log.Printf("chat: send to mesh failed, leaving queued: %v", err)
				continue
			}
			// Map the radio packet id to this queue item so a later ROUTING
			// ACK/NAK (OnDelivery) can be reported as end-to-end delivery proof.
			g.registerAck(packetID, m.ID)
			sent = append(sent, m.ID)
		}

		if len(sent) > 0 {
			if err := g.client.AckChat(ctx, sent); err != nil {
				log.Printf("chat: ack failed (message(s) will be redelivered and may double-send): %v", err)
			}
		}
	}
}

// meshKeyLoop keeps the daemon's extra channel-key ring in sync with FrostTak.
// The radio's own channels are always tried first; these server-held PSKs let
// it open frames for channels another gateway/network configured (which the
// firmware hands up as MeshPacket.encrypted). The periodic refresh also picks
// up channels learned from other gateways since startup; an unknown-key
// callback triggers an earlier refresh, coalesced and rate-limited so a busy
// undecryptable mesh cannot hammer the server.
func (g *gateway) meshKeyLoop(ctx context.Context) {
	g.refreshMeshKeys(ctx)
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.keyRefresh:
			g.keyMu.Lock()
			recent := time.Since(g.lastKeyFetch) < 2*time.Minute
			g.keyMu.Unlock()
			if recent {
				continue
			}
			g.refreshMeshKeys(ctx)
		case <-ticker.C:
			g.refreshMeshKeys(ctx)
		}
	}
}

// refreshMeshKeys downloads the server's channel-key list and installs it on
// the live radio client (and the cache used by later reconnects). A failed
// fetch keeps the previous ring: stale keys are better than none.
func (g *gateway) refreshMeshKeys(ctx context.Context) {
	keys, err := g.client.MeshKeys(ctx)
	g.keyMu.Lock()
	g.lastKeyFetch = time.Now()
	g.keyMu.Unlock()
	if err != nil {
		log.Printf("mesh-keys: refresh failed: %v", err)
		return
	}

	chans := make([]meshtastic.ServerChannel, 0, len(keys))
	for _, k := range keys {
		psk, err := decodePSK(k.Psk)
		if err != nil || len(psk) == 0 {
			continue
		}
		chans = append(chans, meshtastic.ServerChannel{Name: k.Name, PSK: psk})
	}

	g.keyMu.Lock()
	g.serverKeys = chans
	g.keyMu.Unlock()

	g.connMu.Lock()
	mesh := g.mesh
	g.connMu.Unlock()
	if mesh != nil {
		mesh.SetServerChannels(chans)
	}
}

// requestKeyRefresh asks meshKeyLoop for an out-of-band key fetch when a frame
// matches no key. Non-blocking: at most one refresh is pending.
func (g *gateway) requestKeyRefresh() {
	select {
	case g.keyRefresh <- struct{}{}:
	default:
	}
}

// decodePSK accepts the urlsafe-base64 the server stores (padded or raw) and
// tolerates standard base64 from an older row. The result is the raw PSK as
// the radio reports it: 1-byte default-index or 16/32-byte AES key.
func decodePSK(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	for _, enc := range []*base64.Encoding{
		base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 PSK")
}

// rebootSentinelPath is watched by a privileged sibling systemd path unit
// (see deploy/install.sh) that fires a oneshot `reboot` service. We run
// unprivileged under NoNewPrivileges=true, so sudo/setuid can't grant us root
// directly — dropping a file under our RuntimeDirectory and letting a
// root-owned unit act on it is the sandbox-compatible way to ask for a
// reboot. A no-op (logged, non-fatal) on installs from before that sibling
// unit shipped.
const rebootSentinelPath = "/run/ft-cot-gateway/reboot-requested"

func (g *gateway) requestHostReboot() {
	if err := os.WriteFile(rebootSentinelPath, []byte("1"), 0o644); err != nil {
		log.Printf("reboot: could not write sentinel %s: %v (daemon may predate the reboot-watcher unit — reinstall to pick it up)",
			rebootSentinelPath, err)
	}
}

// registerWithRetry registers with FrostTak, retrying with backoff.
func (g *gateway) registerWithRetry(ctx context.Context) error {
	backoff := 2 * time.Second
	for {
		err := g.client.Register(ctx, g.version, g.host)
		if err == nil {
			log.Printf("registered with FrostTak as %s (%s)", g.local.GatewayID, g.host)
			return nil
		}
		log.Printf("register failed: %v (retrying in %s)", err, backoff)
		if !sleepCtx(ctx, backoff) {
			return ctx.Err()
		}
		backoff = nextBackoff(backoff, 60*time.Second)
	}
}

// configPollLoop polls remote config and applies changes live.
func (g *gateway) configPollLoop(ctx context.Context) {
	for {
		interval := time.Duration(g.getRemote().ConfigPollSeconds) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		if !sleepCtx(ctx, interval) {
			return
		}
		poll, err := g.client.GetConfig(ctx)
		if err != nil {
			log.Printf("config: poll failed: %v", err)
			continue
		}
		g.maybeSelfUpdate(ctx, poll.Update) // may replace the binary and exit
		if poll.RestartHost {
			log.Printf("config: admin requested a host reboot")
			g.requestHostReboot()
		} else if poll.RestartService {
			log.Printf("config: admin requested a daemon restart; exiting for systemd to relaunch us")
			os.Exit(0)
		} else if poll.Refresh {
			log.Printf("config: admin requested a fresh channel/radio-config dump; reconnecting")
			g.triggerReconnect()
		}
		if !poll.Found {
			continue
		}
		old := g.getRemote()
		r := poll.Config
		g.setRemote(r)
		g.connMu.Lock()
		if g.mesh != nil {
			g.mesh.SetDebug(r.Debug)
		}
		g.connMu.Unlock()
		if config.ConnectionChanged(old, r) {
			log.Printf("config: connection settings changed (%s/%s -> %s/%s), reconnecting radio",
				old.Connection, deviceDesc(old), r.Connection, deviceDesc(r))
			g.triggerReconnect()
		}
	}
}

// heartbeatLoop posts heartbeats at the configured interval.
func (g *gateway) heartbeatLoop(ctx context.Context) {
	for {
		interval := time.Duration(g.getRemote().HeartbeatSeconds) * time.Second
		if interval <= 0 {
			interval = 30 * time.Second
		}
		if !sleepCtx(ctx, interval) {
			return
		}
		detail := g.heartbeatDetail()
		if err := g.client.Heartbeat(ctx, g.version, detail); err != nil {
			log.Printf("heartbeat failed: %v", err)
		}
	}
}

func (g *gateway) heartbeatDetail() fttak.HeartbeatDetail {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	nodes := 0
	var channels []fttak.ChannelInfo
	var radioConfig map[string]any
	if g.mesh != nil {
		nodes = g.mesh.NodeCount()
		for _, ch := range g.mesh.Channels() {
			channels = append(channels, fttak.ChannelInfo{
				Index:           ch.Index,
				Name:            ch.Name,
				Role:            ch.Role,
				PSK:             ch.PSKBase64,
				UplinkEnabled:   ch.UplinkEnabled,
				DownlinkEnabled: ch.DownlinkEnabled,
			})
		}
		radioConfig = g.mesh.RadioConfigSnapshot()
	}
	return fttak.HeartbeatDetail{
		Connection:  g.getRemote().Connection,
		Nodes:       nodes,
		Connected:   g.connected,
		LastError:   g.lastError,
		Update:      g.updateStatus,
		Channels:    channels,
		RadioConfig: radioConfig,
	}
}

// maybeSelfUpdate acts on a server update instruction: if it names a different
// version than ours, download + verify + swap the binary and exit so systemd
// relaunches the new build. A given target is retried at most every 10 minutes
// so a persistently-failing release can't spin the download. A no-op in dry-run
// or when there's nothing to do.
func (g *gateway) maybeSelfUpdate(ctx context.Context, upd *fttak.UpdateInfo) {
	if g.dryRun || upd == nil || upd.Version == "" || upd.Version == g.version {
		return
	}

	// Only self-update when the config channel is HTTPS: the update URL + SHA256
	// both arrive from the server, so an unauthenticated channel could forge a
	// (pinned-GitHub but attacker-chosen-version) swap. The redirect self-heal
	// normally upgrades an http base to https well before the first poll.
	if !g.client.Secure() {
		g.connMu.Lock()
		g.updateStatus = "update blocked: set 'server' to an https:// URL"
		g.connMu.Unlock()
		log.Printf("update: refusing to self-update over a non-HTTPS server; set 'server' in config.yaml to https://")
		return
	}

	g.connMu.Lock()
	if upd.Version == g.lastUpdateVersion && time.Since(g.lastUpdateAt) < 10*time.Minute {
		g.connMu.Unlock()
		return
	}
	g.lastUpdateVersion = upd.Version
	g.lastUpdateAt = time.Now()
	g.updateStatus = "updating to " + upd.Version
	g.connMu.Unlock()

	log.Printf("update: %s -> %s, downloading %s", g.version, upd.Version, upd.URL)
	if err := selfupdate.Apply(ctx, upd.URL, upd.SHA256); err != nil {
		g.connMu.Lock()
		g.updateStatus = "update to " + upd.Version + " failed: " + err.Error()
		g.connMu.Unlock()
		log.Printf("update: failed: %v", err)
		_ = g.client.Heartbeat(ctx, g.version, g.heartbeatDetail()) // surface the failure promptly
		return
	}

	log.Printf("update: installed %s, restarting", upd.Version)
	g.connMu.Lock()
	g.updateStatus = "restarting into " + upd.Version
	g.connMu.Unlock()
	_ = g.client.Heartbeat(ctx, g.version, g.heartbeatDetail())
	os.Exit(0) // systemd (Restart=always) relaunches the replaced binary
}

func (g *gateway) setConnState(connected bool, lastErr string) {
	g.connMu.Lock()
	g.connected = connected
	if lastErr != "" {
		g.lastError = lastErr
	}
	g.connMu.Unlock()
}

func (g *gateway) triggerReconnect() {
	select {
	case g.reconnect <- struct{}{}:
	default:
	}
}

// meshLoop maintains the Meshtastic connection, reconnecting on failure or when
// connection settings change.
func (g *gateway) meshLoop(ctx context.Context) {
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		r := g.getRemote()
		cc := meshtastic.ConnConfig{
			Connection: r.Connection,
			DevicePath: r.DevicePath,
			TCPHost:    r.TCPHost,
			TCPPort:    r.TCPPort,
		}
		mc, err := meshtastic.NewClient(cc)
		if err != nil {
			g.setConnState(false, err.Error())
			log.Printf("meshtastic: connect failed: %v (retry in %s)", err, backoff)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, 60*time.Second)
			continue
		}

		mc.SetDebug(r.Debug)
		mc.SetOnUnknownKey(g.requestKeyRefresh)
		g.keyMu.Lock()
		cachedKeys := append([]meshtastic.ServerChannel(nil), g.serverKeys...)
		g.keyMu.Unlock()
		if len(cachedKeys) > 0 {
			mc.SetServerChannels(cachedKeys)
		}
		g.connMu.Lock()
		g.mesh = mc
		g.connMu.Unlock()

		runCtx, cancelRun := context.WithCancel(ctx)
		// Cancel this connection's context if a reconnect is requested.
		go func() {
			select {
			case <-runCtx.Done():
			case <-g.reconnect:
				log.Printf("meshtastic: reconnect requested")
				cancelRun()
			}
		}()
		// Closing the transport unblocks any in-flight blocking read, so a
		// cancelled context (shutdown or reconnect) tears the connection down
		// promptly instead of hanging on a silent radio.
		go func() {
			<-runCtx.Done()
			mc.Close()
		}()

		// Handshake with a hard timeout, in case the node connects but never
		// completes the config dump.
		hsErr := make(chan error, 1)
		go func() { hsErr <- mc.Handshake(runCtx) }()
		var handshakeErr error
		select {
		case handshakeErr = <-hsErr:
		case <-time.After(35 * time.Second):
			handshakeErr = fmt.Errorf("handshake timed out")
		case <-ctx.Done():
			cancelRun()
			return
		}
		if handshakeErr != nil {
			g.setConnState(false, handshakeErr.Error())
			log.Printf("meshtastic: handshake failed: %v", handshakeErr)
			cancelRun()
			if ctx.Err() != nil {
				return
			}
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff, 60*time.Second)
			continue
		}

		g.setConnState(true, "")
		backoff = 2 * time.Second // reset after a good connect
		log.Printf("meshtastic: connected (%s), relaying to FrostTak", deviceDesc(r))

		runErr := mc.Run(runCtx, &handler{gw: g})
		cancelRun()
		mc.Close()
		g.setConnState(false, errString(runErr))

		if ctx.Err() != nil {
			return
		}
		log.Printf("meshtastic: connection ended: %v (reconnecting in %s)", runErr, backoff)
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = nextBackoff(backoff, 60*time.Second)
	}
}

// redistributeLoop is DISABLED. It used to pull the server's central
// Meshtastic node DB and re-announce learned nodes onto this gateway's mesh
// via SendNodeInfo(0, otherNode) — but the Meshtastic firmware's client API
// unconditionally zeroes (and the router then reassigns) MeshPacket.from for
// anything submitted over USB/TCP: see meshtastic/firmware's
// MeshService.cpp, handleToRadio(): "p.from = 0; // We don't let clients
// assign nodenums to their sent messages". There is no way for this daemon
// to transmit a packet attributed to any node other than the gateway's own
// locally-attached radio. The old behavior did NOT announce "node X exists"
// to this mesh — it made the GATEWAY'S OWN RADIO periodically broadcast node
// X's long/short name as its own identity, cycling through every learned
// node every 10 minutes, which is actively harmful (it corrupts how this
// gateway's own node appears to the rest of its local mesh). Left as a
// no-op (rather than removed) as a placeholder for a real fix — identity-
// preserving cross-mesh relay needs the node's own MQTT module pointed at a
// broker (Meshtastic's actual bridging mechanism, which injects packets via
// a different path that preserves the original from), not this client API.
func (g *gateway) redistributeLoop(ctx context.Context) {
	<-ctx.Done()
}

// ----- event handler: mesh -> CoT -> FrostTak -----

type handler struct {
	gw *gateway
}

func (h *handler) OnPosition(ev meshtastic.PositionEvent) {
	r := h.gw.getRemote()
	uid := meshUID(ev.Node.ID)
	p := cot.PLI{
		UID:        uid,
		Type:       r.CotType,
		Lat:        ev.Lat,
		Lon:        ev.Lon,
		Hae:        ev.Alt,
		HasHae:     ev.Node.HasPos && ev.Alt != 0,
		Callsign:   callsign(r.CallsignPrefix, ev.Node),
		GroupName:  r.GroupName,
		GroupRole:  r.GroupRole,
		Version:    h.gw.version,
		Battery:    ev.Battery,
		HasBattery: ev.HasBatt,
		Remarks:    fmt.Sprintf("via mesh; SNR %.1f RSSI %d hops %d", ev.SNR, ev.RSSI, ev.Hops),
		Now:        time.Now(),
		Stale:      time.Now().Add(time.Duration(r.StaleSeconds) * time.Second),
	}

	xml := cot.BuildPLI(p)
	if h.gw.dryRun {
		h.gw.emit(xml)
		return
	}
	ok := h.gw.emit(xml)
	// Proof-of-delivery + full audit: report EVERY position in/out. Positions
	// are bridged to ATAK as PLI; bridged reflects the CoT POST succeeding.
	h.gw.reportAudit(fttak.InboundReport{
		Index:       ev.Channel,
		MessageType: "position",
		NodeId:      ev.Node.ID,
		ShortName:   callsign(r.CallsignPrefix, ev.Node),
		Lat:         ev.Lat,
		Lon:         ev.Lon,
		HasPos:      true,
		Snr:         ev.SNR,
		Rssi:        ev.RSSI,
		Hops:        ev.Hops,
		PacketId:    strconv.FormatUint(uint64(ev.PacketID), 10),
		Channel:     ev.ChannelName,
		AuditOnly:   true,
		Bridged:     ok,
		Outcome:     outcome(ok, "bridged", "failed"),
		CotUid:      uid,
	})
}

// OnText forwards EVERY received mesh text to the server, which owns all
// bridging policy (channel binding, scoping, relay to other gateways) and the
// audit. The daemon deliberately keeps no routing logic — that kept the two
// drifting out of sync — it's a dumb pipe that reports what it heard.
func (h *handler) OnText(ev meshtastic.TextEvent) {
	shortName := ev.Node.ShortName
	if shortName == "" {
		shortName = ev.Node.Callsign
	}
	if shortName == "" {
		shortName = ev.Node.ID
	}
	report := fttak.InboundReport{
		Index:       ev.Channel,
		MessageType: "chat",
		PacketId:    strconv.FormatUint(uint64(ev.PacketID), 10),
		Text:        ev.Text,
		NodeId:      ev.Node.ID,
		ShortName:   shortName,
		Lat:         ev.Node.LastLat,
		Lon:         ev.Node.LastLon,
		HasPos:      ev.Node.HasPos,
		Snr:         ev.SNR,
		Rssi:        ev.RSSI,
		Hops:        ev.Hops,
		Channel:     ev.ChannelName,
	}
	if h.gw.dryRun {
		log.Printf("chat: mesh->FrostTak (dry-run): index=%d %q from %s", ev.Channel, ev.Text, ev.Node.ID)
		return
	}
	// A bounded context keeps a hung server (three retry attempts, each with
	// its own 20s HTTP timeout) from wedging the mesh read loop.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	outcome, err := h.gw.client.ReportInbound(ctx, report)
	cancel()
	if err != nil {
		log.Printf("chat: mesh->FrostTak report failed: %v", err)
		return
	}
	log.Printf("chat: mesh->FrostTak: index=%d %q from %s -> %s", ev.Channel, ev.Text, ev.Node.ID, outcome)
}

// OnNodeInfo reports a node-identity announce (NODEINFO_APP). This is purely
// inbound — the mesh node is identifying itself, so there's none of the
// firmware "p.from = 0" spoofing risk that killed redistributeLoop (that was
// about this gateway TRANSMITTING an announce on behalf of another node).
// If we already have a cached last-known position for the node, re-emit it
// as a fresh PLI so the corrected callsign/identity reaches TAK immediately
// instead of waiting for the node's next GPS fix. With no cached position
// there's nothing geospatial to bridge yet, so it stays audit-only.
func (h *handler) OnNodeInfo(ev meshtastic.NodeInfoEvent) {
	if h.gw.dryRun {
		log.Printf("nodeinfo: mesh->FrostTak (dry-run): %s %q", ev.Node.ID, ev.Node.Callsign)
		return
	}
	r := h.gw.getRemote()
	var uid string
	bridged := false
	outcomeStr := "not-bridged"
	if ev.Node.HasPos {
		uid = meshUID(ev.Node.ID)
		p := cot.PLI{
			UID:        uid,
			Type:       r.CotType,
			Lat:        ev.Node.LastLat,
			Lon:        ev.Node.LastLon,
			Hae:        ev.Node.LastAlt,
			HasHae:     ev.Node.LastAlt != 0,
			Callsign:   callsign(r.CallsignPrefix, ev.Node),
			GroupName:  r.GroupName,
			GroupRole:  r.GroupRole,
			Version:    h.gw.version,
			Battery:    ev.Node.Battery,
			HasBattery: ev.Node.HasBatt,
			Remarks:    "via mesh; identity update (nodeinfo), last-known position",
			Now:        time.Now(),
			Stale:      time.Now().Add(time.Duration(r.StaleSeconds) * time.Second),
		}
		bridged = h.gw.emit(cot.BuildPLI(p))
		outcomeStr = outcome(bridged, "bridged", "failed")
	}
	h.gw.reportAudit(fttak.InboundReport{
		Index:       ev.Channel,
		MessageType: "nodeinfo",
		NodeId:      ev.Node.ID,
		ShortName:   ev.Node.ShortName,
		PacketId:    strconv.FormatUint(uint64(ev.PacketID), 10),
		Snr:         ev.SNR,
		Rssi:        ev.RSSI,
		Hops:        ev.Hops,
		Channel:     ev.ChannelName,
		AuditOnly:   true,
		Bridged:     bridged,
		Outcome:     outcomeStr,
		Text:        ev.Node.Callsign,
		NodeNum:     strconv.FormatUint(uint64(ev.Node.Num), 10),
		HwModel:     strconv.FormatInt(int64(ev.Node.HwModel), 10),
		Role:        strconv.FormatInt(int64(ev.Node.Role), 10),
		PublicKey:   base64.StdEncoding.EncodeToString(ev.Node.PublicKey),
		CotUid:      uid,
	})
}

// OnTelemetry reports a telemetry frame (TELEMETRY_APP). Not bridged to chat;
// tracked so every meshtastic message in is visible. Battery updates the node.
func (h *handler) OnTelemetry(ev meshtastic.TelemetryEvent) {
	if h.gw.dryRun {
		return
	}
	h.gw.reportAudit(fttak.InboundReport{
		Index:       ev.Channel,
		MessageType: "telemetry",
		NodeId:      ev.Node.ID,
		ShortName:   ev.Node.ShortName,
		PacketId:    strconv.FormatUint(uint64(ev.PacketID), 10),
		Snr:         ev.SNR,
		Rssi:        ev.RSSI,
		Hops:        ev.Hops,
		Channel:     ev.ChannelName,
		AuditOnly:   true,
		Bridged:     false,
		Outcome:     "not-bridged",
	})
}

// OnDelivery relays a mesh ROUTING ACK/NAK to the server as end-to-end delivery
// proof for the matching outbound message. Best-effort and off the read loop.
func (h *handler) OnDelivery(ev meshtastic.DeliveryEvent) {
	itemID, ok := h.gw.resolveAck(ev.RequestId)
	if !ok {
		return // not one of ours (or already expired)
	}
	result := fttak.DeliveryResult{Id: itemID, Ack: ev.Ack, Reason: ev.Reason}
	if ev.Ack {
		log.Printf("chat: mesh ACK for %s", itemID)
	} else {
		log.Printf("chat: mesh NAK for %s (%s)", itemID, ev.Reason)
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := h.gw.client.ReportDelivery(ctx, []fttak.DeliveryResult{result}); err != nil {
			log.Printf("chat: delivery report failed: %v", err)
		}
	}()
}

// emit prints (dry run) or POSTs the CoT XML with retry/backoff. Returns
// whether the event was accepted (proof-of-delivery for mesh->ATAK).
func (g *gateway) emit(xml string) bool {
	if g.dryRun {
		fmt.Println(xml)
		return true
	}
	ctx := context.Background()
	backoff := 1 * time.Second
	for attempt := 0; attempt < 5; attempt++ {
		err := g.client.PostCoT(ctx, xml)
		if err == nil {
			log.Printf("cot: accepted (%d bytes)", len(xml))
			return true
		}
		log.Printf("cot: post failed (attempt %d): %v", attempt+1, err)
		time.Sleep(backoff)
		backoff = nextBackoff(backoff, 30*time.Second)
	}
	log.Printf("cot: giving up after retries, dropping event")
	return false
}

// reportAudit sends a best-effort audit-only inbound report (non-chat mesh
// traffic + delivery proof for bridged non-chat). Failures are logged, never
// block the read loop, and are bounded by ReportInbound's short retry window.
func (g *gateway) reportAudit(r fttak.InboundReport) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := g.client.ReportInbound(ctx, r); err != nil {
			log.Printf("audit: report failed (%s %s): %v", r.MessageType, r.NodeId, err)
		}
	}()
}

// outcome returns okStr when ok is true else failStr.
func outcome(ok bool, okStr, failStr string) string {
	if ok {
		return okStr
	}
	return failStr
}

// ----- helpers -----

func meshUID(nodeID string) string {
	return "meshtastic-" + nodeID
}

func callsign(prefix string, n meshtastic.Node) string {
	name := n.Callsign
	if name == "" {
		name = n.ShortName
	}
	if name == "" {
		name = n.ID
	}
	return prefix + name
}

func deviceDesc(r config.Remote) string {
	if strings.EqualFold(r.Connection, "tcp") {
		return fmt.Sprintf("%s:%d", r.TCPHost, r.TCPPort)
	}
	if r.DevicePath == "" {
		return "auto"
	}
	return r.DevicePath
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// sleepCtx sleeps for d or until ctx is cancelled. Returns false if cancelled.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func nextBackoff(cur, max time.Duration) time.Duration {
	next := cur * 2
	if next > max {
		return max
	}
	return next
}
