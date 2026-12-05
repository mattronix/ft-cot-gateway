package meshtastic

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Node holds the last-known state for a mesh node, keyed by node number.
type Node struct {
	Num       uint32
	ID        string // canonical "!%08x"
	Callsign  string // long name
	ShortName string
	LastLat   float64
	LastLon   float64
	LastAlt   float64
	HasPos    bool
	Battery   int
	HasBatt   bool
	HwModel   int32  // Meshtastic hw_model enum (0 unknown)
	Role      int32  // Meshtastic role enum
	PublicKey []byte // advertised PKI public key (nil if none)
}

// ConnConfig describes how to reach the node.
type ConnConfig struct {
	Connection string // "usb" or "tcp"
	DevicePath string
	TCPHost    string
	TCPPort    int
}

// PositionEvent is emitted when a node reports a position (PLI).
type PositionEvent struct {
	Node     Node
	Lat, Lon float64
	Alt      float64
	Battery  int
	HasBatt  bool
	SNR      float32
	RSSI     int
	Hops     int
	PacketID uint32
	Channel  int32
	// ChannelName is the Meshtastic channel name the frame decoded on (empty
	// when the radio did not report / we could not resolve one).
	ChannelName string
}

// TextEvent is emitted when a node sends a text message (GeoChat).
type TextEvent struct {
	Node        Node
	Text        string
	Channel     int32  // local channel INDEX this packet arrived on (-1 = unknown)
	ChannelName string // Meshtastic channel name, when known
	PacketID    uint32 // Meshtastic packet id (for proof-of-delivery correlation)
	SNR         float32
	RSSI        int
	Hops        int
}

// NodeInfoEvent is emitted when a node announces its identity (NODEINFO_APP).
type NodeInfoEvent struct {
	Node        Node
	PacketID    uint32
	SNR         float32
	RSSI        int
	Hops        int
	Channel     int32
	ChannelName string
}

// TelemetryEvent is emitted when a node sends telemetry (TELEMETRY_APP).
type TelemetryEvent struct {
	Node        Node
	PacketID    uint32
	SNR         float32
	RSSI        int
	Hops        int
	Channel     int32
	ChannelName string
	Battery     int
	HasBatt     bool
	RawLen      int
}

// DeliveryEvent is emitted when the firmware returns a ROUTING-app ACK/NAK for
// a packet we sent (correlated by RequestId == the id SendText returned). Ack is
// true when the mesh confirmed delivery (routing error NONE); on failure Reason
// carries the firmware's error string.
type DeliveryEvent struct {
	RequestId uint32
	Ack       bool
	Reason    string
}

// Handler receives translated mesh events.
type Handler interface {
	OnPosition(PositionEvent)
	OnText(TextEvent)
	OnDelivery(DeliveryEvent)
	OnNodeInfo(NodeInfoEvent)
	OnTelemetry(TelemetryEvent)
}

// Client manages a single connection to a Meshtastic node.
type Client struct {
	cfg       ConnConfig
	transport Transport
	reader    *frameReader

	mu           sync.RWMutex
	nodes        map[uint32]*Node
	myNodeNum    uint32
	channels     map[int32]Channel
	radioConfig  map[string]any
	moduleConfig map[string]any

	// keyMu guards the channel-key ring. radioKeys are derived from the
	// node's own handshake channel list (what it can decode natively);
	// serverKeys are extra PSKs downloaded from FrostTak, which let us open
	// frames for channels this radio has never been configured with. keys is
	// the deduplicated union used on the hot decrypt path.
	keyMu      sync.RWMutex
	radioKeys  []channelKey
	serverKeys []channelKey
	keys       []channelKey

	// unknownKey is the optional callback fired (rate-limited by the caller)
	// when an encrypted frame matches none of the keys we currently hold, so
	// the gateway can fetch a fresh key list from the server.
	unknownKey atomic.Value // func()

	writeMu sync.Mutex

	// debug gates per-frame decode logging (every FromRadio packet, not just
	// the ones that produce a text/position/nodeinfo event) — set live from
	// the remote config's Debug flag, read on the hot decode path, hence
	// atomic rather than the mu above (avoids taking that lock per-packet).
	debug atomic.Bool
}

// SetDebug toggles per-frame decode logging live (called whenever the remote
// config changes, so flipping Debug on/off from the admin UI takes effect on
// the next frame — no reconnect needed).
func (c *Client) SetDebug(on bool) {
	c.debug.Store(on)
}

// sendFrame serializes writes to the transport.
func (c *Client) sendFrame(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeFrame(c.transport, payload)
}

// NewClient dials/opens the configured transport. It does NOT perform the
// handshake; call Handshake after construction.
func NewClient(cfg ConnConfig) (*Client, error) {
	var t Transport
	var err error
	switch strings.ToLower(cfg.Connection) {
	case "tcp":
		port := cfg.TCPPort
		if port == 0 {
			port = 4403
		}
		t, err = openTCP(cfg.TCPHost, port)
	default: // usb / serial
		dev := cfg.DevicePath
		if dev == "" {
			dev, err = detectSerialPort()
			if err != nil {
				return nil, fmt.Errorf("auto-detect serial: %w", err)
			}
			log.Printf("meshtastic: auto-detected serial device %s", dev)
		}
		t, err = openSerial(dev)
	}
	if err != nil {
		return nil, err
	}
	c := &Client{
		cfg:          cfg,
		transport:    t,
		reader:       newFrameReader(t, nil),
		nodes:        make(map[uint32]*Node),
		channels:     make(map[int32]Channel),
		radioConfig:  make(map[string]any),
		moduleConfig: make(map[string]any),
	}
	c.reader.logFn = func(line string) {
		log.Printf("meshtastic[fw]: %s", strings.TrimSpace(line))
	}
	return c, nil
}

// SendText broadcasts a text message onto the mesh on the given channel index
// and returns the packet id it was sent with. want_ack is set so the firmware
// returns a ROUTING ACK/NAK correlated by that id (surfaced via Handler.
// OnDelivery) — the caller uses it as proof of delivery onto the mesh.
func (c *Client) SendText(channel int32, text string) (uint32, error) {
	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	pkt := &MeshPacket{
		To:      broadcastNodeNum,
		Channel: uint32(channel),
		ID:      id,
		WantAck: true,
		Decoded: &Data{Portnum: PortNumTextMessage, Payload: []byte(text)},
	}
	if err := c.sendFrame((&ToRadio{Packet: pkt}).Marshal()); err != nil {
		return 0, err
	}
	return id, nil
}

// SendNodeInfo broadcasts a NodeInfo (NODEINFO_APP) on the given channel.
//
// WARNING: do not use this to "redistribute" or "relay" another node's
// identity cross-mesh. The firmware unconditionally zeroes (then reassigns to
// the local radio) MeshPacket.from for anything submitted over this client
// API — see meshtastic/firmware's MeshService.cpp, handleToRadio(): "we
// don't let clients assign nodenums to their sent messages". Calling this
// with a User describing some OTHER node makes THIS gateway's own radio
// broadcast that node's name/id as ITS OWN identity — it does not inform the
// mesh that the other node exists. (This bit the old redistributeLoop; see
// its removal in run.go.) Only safe for announcing the LOCALLY-ATTACHED
// node's own identity.
func (c *Client) SendNodeInfo(channel int32, u User) (uint32, error) {
	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	pkt := &MeshPacket{
		To:      broadcastNodeNum,
		Channel: uint32(channel),
		ID:      id,
		Decoded: &Data{Portnum: PortNumNodeInfo, Payload: u.MarshalUser()},
	}
	if err := c.sendFrame((&ToRadio{Packet: pkt}).Marshal()); err != nil {
		return 0, err
	}
	return id, nil
}

// SendPosition broadcasts a Position (POSITION_APP) on the given channel.
//
// WARNING: same constraint as SendNodeInfo above — the firmware always
// attributes a client-API-submitted packet to the locally-attached radio's
// own node number. This can only announce the LOCAL node's own position; it
// cannot be used to relay another node's position cross-mesh (that would
// make this gateway's own radio appear to "teleport" to the other node's
// location, not inform the mesh that the other node exists there).
func (c *Client) SendPosition(channel int32, lat, lon, alt float64, hasAlt bool) (uint32, error) {
	id := rand.Uint32()
	if id == 0 {
		id = 1
	}
	pkt := &MeshPacket{
		To:      broadcastNodeNum,
		Channel: uint32(channel),
		ID:      id,
		Decoded: &Data{Portnum: PortNumPosition, Payload: MarshalPosition(lat, lon, alt, hasAlt)},
	}
	if err := c.sendFrame((&ToRadio{Packet: pkt}).Marshal()); err != nil {
		return 0, err
	}
	return id, nil
}

// Close shuts the transport down.
func (c *Client) Close() error {
	if c.transport != nil {
		return c.transport.Close()
	}
	return nil
}

// NodeCount returns the number of known nodes.
func (c *Client) NodeCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.nodes)
}

// MyNodeNum returns the gateway node's own number (0 until handshake).
func (c *Client) MyNodeNum() uint32 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.myNodeNum
}

// Handshake sends want_config_id and drains the initial config dump until the
// node replies with config_complete_id == our nonce.
func (c *Client) Handshake(ctx context.Context) error {
	nonce := rand.Uint32()
	if nonce == 0 {
		nonce = 1
	}
	tr := &ToRadio{WantConfigID: &nonce}
	if err := c.sendFrame(tr.Marshal()); err != nil {
		return fmt.Errorf("send want_config_id: %w", err)
	}

	deadline := time.Now().Add(30 * time.Second)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("handshake timed out waiting for config_complete_id")
		}
		payload, err := c.reader.readFrame()
		if err != nil {
			return fmt.Errorf("handshake read: %w", err)
		}
		fr, err := UnmarshalFromRadio(payload)
		if err != nil {
			log.Printf("meshtastic: skipping unparseable FromRadio: %v", err)
			continue
		}
		switch {
		case fr.MyInfo != nil:
			c.mu.Lock()
			c.myNodeNum = fr.MyInfo.MyNodeNum
			c.mu.Unlock()
			log.Printf("meshtastic: my node num = %s", NodeID(fr.MyInfo.MyNodeNum))
		case fr.NodeInfo != nil:
			c.seedNode(fr.NodeInfo)
		case fr.Channel != nil:
			c.storeChannel(fr.Channel)
		case fr.ConfigRaw != nil:
			c.mergeRadioConfig(c.radioConfig, fr.ConfigRaw)
		case fr.ModuleConfigRaw != nil:
			c.mergeRadioConfig(c.moduleConfig, fr.ModuleConfigRaw)
		case fr.ConfigCompleteID != nil:
			if *fr.ConfigCompleteID == nonce {
				c.rebuildRadioKeys()
				log.Printf("meshtastic: handshake complete, %d nodes known, %d channel key(s) loaded",
					c.NodeCount(), c.KeyCount())
				return nil
			}
		}
	}
}

// Run reads live packets and dispatches translated events until ctx is done or
// the transport fails. It also sends a periodic ToRadio{heartbeat} (~every 5
// minutes) to keep the node link alive (important for TCP).
func (c *Client) Run(ctx context.Context, h Handler) error {
	hbCtx, cancelHB := context.WithCancel(ctx)
	defer cancelHB()
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-t.C:
				if err := c.sendFrame((&ToRadio{Heartbeat: true}).Marshal()); err != nil {
					log.Printf("meshtastic: node heartbeat failed: %v", err)
				}
			}
		}
	}()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		payload, err := c.reader.readFrame()
		if err != nil {
			return fmt.Errorf("read: %w", err)
		}
		fr, err := UnmarshalFromRadio(payload)
		if err != nil {
			log.Printf("meshtastic: skipping unparseable FromRadio: %v", err)
			continue
		}
		if fr.NodeInfo != nil {
			c.seedNode(fr.NodeInfo)
		}
		if fr.Channel != nil {
			// A live channel reconfiguration (add/remove/PSK change) must be
			// reflected in the keyring immediately, not only at next connect.
			c.storeChannel(fr.Channel)
		}
		if fr.Packet == nil {
			continue
		}
		mp := fr.Packet
		if mp.Decoded == nil {
			if len(mp.Encrypted) == 0 {
				continue
			}
			entry, d, ok := c.decryptPacket(mp)
			if !ok {
				if c.debug.Load() {
					log.Printf("meshtastic: undecryptable frame id=0x%08x from=!%08x channelHash=0x%02x encrypted=%dB hops=%d snr=%.1f rssi=%d",
						mp.ID, mp.From, uint8(mp.Channel), len(mp.Encrypted), mp.HopLimit, mp.RxSnr, mp.RxRssi)
				}
				c.notifyUnknownKey()
				continue
			}
			mp.Decoded = d
			mp.ChannelIndex = entry.index
			mp.ChannelName = entry.name
			if c.debug.Load() {
				log.Printf("meshtastic: decrypted frame id=0x%08x from=!%08x key=%q source=%s index=%d portnum=%d payload=%dB hops=%d snr=%.1f rssi=%d",
					mp.ID, mp.From, entry.name, entry.source, entry.index, d.Portnum, len(d.Payload),
					mp.HopLimit, mp.RxSnr, mp.RxRssi)
			}
		} else {
			mp.ChannelName = c.channelName(mp.ChannelIndex)
		}
		if c.debug.Load() {
			log.Printf("meshtastic: frame id=0x%08x from=!%08x channel=%d name=%q portnum=%d payload=%dB hops=%d snr=%.1f rssi=%d",
				mp.ID, mp.From, mp.ChannelIndex, mp.ChannelName, mp.Decoded.Portnum, len(mp.Decoded.Payload),
				mp.HopLimit, mp.RxSnr, mp.RxRssi)
		}
		c.handlePacket(mp, h)
	}
}

func (c *Client) handlePacket(mp *MeshPacket, h Handler) {
	d := mp.Decoded

	// Routing ACK/NAK must be handled BEFORE the self-traffic filter below: for
	// a broadcast want_ack, the firmware generates an implicit ACK whose `from`
	// IS our own node, so the usual "ignore our own traffic" rule would discard
	// the very proof-of-delivery we asked for.
	if d.Portnum == PortNumRouting {
		if code, ok := RoutingError(d.Payload); ok && d.RequestId != 0 {
			h.OnDelivery(DeliveryEvent{
				RequestId: d.RequestId,
				Ack:       code == 0,
				Reason:    RoutingErrorName(code),
			})
		}
		return
	}

	my := c.MyNodeNum()
	if mp.From == my && my != 0 {
		return // ignore our own traffic
	}
	switch d.Portnum {
	case PortNumTextMessage:
		// A text addressed to one node (rather than the broadcast address) is
		// a PKI direct message. The firmware often decodes it precisely
		// because this radio is the recipient; relaying it would publish a
		// private DM onto the whole FrostTak channel. Channel chat is always
		// broadcast, so anything else is never bridged.
		if mp.To != 0 && mp.To != broadcastNodeNum {
			if c.debug.Load() {
				log.Printf("meshtastic: ignoring direct text from=!%08x to=!%08x id=0x%08x",
					mp.From, mp.To, mp.ID)
			}
			return
		}
		node := c.getOrCreate(mp.From)
		h.OnText(TextEvent{
			Node:        *node,
			Text:        string(d.Payload),
			Channel:     mp.ChannelIndex,
			ChannelName: mp.ChannelName,
			PacketID:    mp.ID,
			SNR:         mp.RxSnr,
			RSSI:        int(mp.RxRssi),
			Hops:        int(mp.HopLimit),
		})
	case PortNumPosition:
		pos, err := unmarshalPosition(d.Payload)
		if err != nil {
			log.Printf("meshtastic: bad position payload: %v", err)
			return
		}
		node := c.updatePosition(mp.From, pos)
		if !node.HasPos {
			return
		}
		h.OnPosition(PositionEvent{
			Node:        *node,
			Lat:         node.LastLat,
			Lon:         node.LastLon,
			Alt:         node.LastAlt,
			Battery:     node.Battery,
			HasBatt:     node.HasBatt,
			SNR:         mp.RxSnr,
			RSSI:        int(mp.RxRssi),
			Hops:        int(mp.HopLimit),
			PacketID:    mp.ID,
			Channel:     mp.ChannelIndex,
			ChannelName: mp.ChannelName,
		})
	case PortNumNodeInfo:
		user, err := unmarshalUser(d.Payload)
		if err != nil {
			log.Printf("meshtastic: bad user payload: %v", err)
			return
		}
		c.updateUser(mp.From, user)
		h.OnNodeInfo(NodeInfoEvent{
			Node:        *c.getOrCreate(mp.From),
			PacketID:    mp.ID,
			SNR:         mp.RxSnr,
			RSSI:        int(mp.RxRssi),
			Hops:        int(mp.HopLimit),
			Channel:     mp.ChannelIndex,
			ChannelName: mp.ChannelName,
		})
	case PortNumTelemetry:
		tel, err := UnmarshalTelemetry(d.Payload)
		if err != nil {
			return
		}
		hadBatt := false
		batt := 0
		if tel.HasBattery {
			c.updateBattery(mp.From, tel.BatteryLevel)
			hadBatt = true
			batt = tel.BatteryLevel
		}
		h.OnTelemetry(TelemetryEvent{
			Node:        *c.getOrCreate(mp.From),
			PacketID:    mp.ID,
			SNR:         mp.RxSnr,
			RSSI:        int(mp.RxRssi),
			Hops:        int(mp.HopLimit),
			Channel:     mp.ChannelIndex,
			ChannelName: mp.ChannelName,
			Battery:     batt,
			HasBatt:     hadBatt,
			RawLen:      len(d.Payload),
		})
	}
}

// mergeRadioConfig decodes one Config/ModuleConfig sub-message (the node sends
// one FromRadio per sub-config — device, lora, mqtt, telemetry, …, each a
// distinct key in the oneof) and merges its top-level keys into dst.
func (c *Client) mergeRadioConfig(dst map[string]any, raw []byte) {
	decoded := DecodeUnknown(raw)
	if decoded == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range decoded {
		dst[k] = v
	}
}

// RadioConfigSnapshot returns the node's raw Config/ModuleConfig dump
// (decoded generically — see DecodeUnknown) for debugging/future use, or nil
// if nothing has been captured yet.
func (c *Client) RadioConfigSnapshot() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if len(c.radioConfig) == 0 && len(c.moduleConfig) == 0 {
		return nil
	}
	// Shallow-copy both maps: each is only ever mutated by whole-key
	// replacement (never in-place), so a shallow copy is safe to use lock-free
	// after we return (e.g. while json-marshaling it on the heartbeat path).
	cfg := make(map[string]any, len(c.radioConfig))
	for k, v := range c.radioConfig {
		cfg[k] = v
	}
	mod := make(map[string]any, len(c.moduleConfig))
	for k, v := range c.moduleConfig {
		mod[k] = v
	}
	return map[string]any{"config": cfg, "moduleConfig": mod}
}

// ----- channel DB -----

func (c *Client) storeChannel(ch *Channel) {
	c.mu.Lock()
	c.channels[ch.Index] = *ch
	c.mu.Unlock()
	c.rebuildRadioKeys()
	name := ""
	if ch.Settings != nil {
		name = ch.Settings.Name
	}
	log.Printf("meshtastic: channel %d role=%s name=%q", ch.Index, roleName(ch.Role), name)
}

// ChannelInfo is a snapshot of one of the locally-connected node's configured
// channels (including its PSK), as read from the node during the handshake
// config dump. It reflects what the node itself can decode — not what any
// other mesh member is actually transmitting on.
type ChannelInfo struct {
	Index           int32
	Name            string
	Role            string // "primary" | "secondary" | "disabled"
	PSKBase64       string
	UplinkEnabled   bool
	DownlinkEnabled bool
}

// Channels returns the node's configured channels, sorted by index.
func (c *Client) Channels() []ChannelInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ChannelInfo, 0, len(c.channels))
	for _, ch := range c.channels {
		info := ChannelInfo{Index: ch.Index, Role: roleName(ch.Role)}
		if ch.Settings != nil {
			info.Name = ch.Settings.Name
			info.UplinkEnabled = ch.Settings.UplinkEnabled
			info.DownlinkEnabled = ch.Settings.DownlinkEnabled
			if len(ch.Settings.PSK) > 0 {
				info.PSKBase64 = base64.StdEncoding.EncodeToString(ch.Settings.PSK)
			}
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

func roleName(role int32) string {
	switch role {
	case ChannelRolePrimary:
		return "primary"
	case ChannelRoleSecondary:
		return "secondary"
	default:
		return "disabled"
	}
}

// ----- node DB helpers -----

func (c *Client) seedNode(ni *NodeInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodeLocked(ni.Num)
	if ni.User != nil {
		if ni.User.LongName != "" {
			n.Callsign = ni.User.LongName
		}
		if ni.User.ShortName != "" {
			n.ShortName = ni.User.ShortName
		}
	}
	if ni.Position != nil {
		applyPosition(n, ni.Position)
	}
}

func (c *Client) updatePosition(num uint32, pos *Position) *Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodeLocked(num)
	applyPosition(n, pos)
	cp := *n
	return &cp
}

func (c *Client) updateUser(num uint32, u *User) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodeLocked(num)
	if u.LongName != "" {
		n.Callsign = u.LongName
	}
	if u.ShortName != "" {
		n.ShortName = u.ShortName
	}
	n.HwModel = u.HwModel
	n.Role = u.Role
	if len(u.PublicKey) > 0 {
		n.PublicKey = append([]byte(nil), u.PublicKey...)
	}
}

func (c *Client) updateBattery(num uint32, batt int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodeLocked(num)
	n.Battery = batt
	n.HasBatt = true
}

func (c *Client) getOrCreate(num uint32) *Node {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.nodeLocked(num)
	cp := *n
	return &cp
}

// nodeLocked returns the node for num, creating it if missing. Caller holds mu.
func (c *Client) nodeLocked(num uint32) *Node {
	n, ok := c.nodes[num]
	if !ok {
		n = &Node{Num: num, ID: NodeID(num)}
		c.nodes[num] = n
	}
	return n
}

func applyPosition(n *Node, pos *Position) {
	if pos.HasLat && pos.HasLon {
		n.LastLat = float64(pos.LatitudeI) / 1e7
		n.LastLon = float64(pos.LongitudeI) / 1e7
		n.HasPos = true
	}
	if pos.HasAlt {
		n.LastAlt = float64(pos.Altitude)
	}
}

// NodeID returns the canonical "!%08x" form of a node number.
func NodeID(num uint32) string {
	return fmt.Sprintf("!%08x", num)
}
