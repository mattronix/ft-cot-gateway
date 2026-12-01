package fttak

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mattronix/ft-cot-gateway/internal/config"
)

// Client talks to the FrostTak server's gateway + CoT ingest APIs.
type Client struct {
	mu      sync.RWMutex
	server  string // base URL, no trailing slash (guarded by mu; may be upgraded on redirect)
	apiKey  string
	version string // reported to the server so it can decide if we need an update
	arch    string // release asset suffix (amd64|arm64|armv7; "" = self-update disabled)
	http    *http.Client
}

// New constructs a client for the given server base URL, API key, and the
// daemon's own version (so the server can tell it to self-update).
func New(server, apiKey, version string) *Client {
	return &Client{
		server:  strings.TrimRight(server, "/"),
		apiKey:  apiKey,
		version: version,
		arch:    goArch(),
		http: &http.Client{
			Timeout: 20 * time.Second,
			// We handle redirects ourselves (see do). Go's default client
			// would follow a 301 http→https but DOWNGRADE POST→GET and drop
			// the body, so a POST-only route answers 405. Instead we return the
			// 3xx, adopt its target as our base, and retry the same request.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// base returns the current server base URL under the read lock.
func (c *Client) base() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.server
}

// setBase upgrades the server base URL (e.g. after an http→https redirect).
func (c *Client) setBase(b string) {
	c.mu.Lock()
	c.server = strings.TrimRight(b, "/")
	c.mu.Unlock()
}

// Secure reports whether the current server base URL is HTTPS. Self-update is
// gated on this: the update instruction (URL + SHA256) must arrive over an
// authenticated channel, not plain http that a passive attacker could forge.
// The redirect self-heal upgrades an http base to https before this is checked.
func (c *Client) Secure() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return strings.HasPrefix(strings.ToLower(c.server), "https://")
}

func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte) (int, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		base := c.base()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, rdr)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("X-API-Key", c.apiKey)
		// Tell the server our live version + arch so it can hand back a
		// self-update instruction (see GetConfig). Sent on every request, so
		// even the first config poll (before register) reports the right build.
		if c.arch != "" {
			req.Header.Set("X-Gateway-Arch", c.arch)
		}
		if c.version != "" {
			req.Header.Set("X-Gateway-Version", c.version)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, err
		}

		// A front proxy (nginx) may redirect us, classically http→https. Adopt
		// the new scheme/host as our base and retry the SAME request once so a
		// POST stays a POST with its body intact.
		if isRedirect(resp.StatusCode) {
			loc := resp.Header.Get("Location")
			resp.Body.Close()
			if nb := redirectBase(base, loc); attempt == 0 && nb != "" && nb != base {
				log.Printf("fttak: server %s redirected to %s; switching base URL", base, nb)
				c.setBase(nb)
				continue
			}
			return resp.StatusCode, nil, fmt.Errorf("unexpected redirect to %q (set 'server' in config.yaml to that URL)", loc)
		}

		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return resp.StatusCode, respBody, nil
	}
	return 0, nil, fmt.Errorf("too many redirects")
}

// isRedirect reports whether code is a 3xx the server might answer with.
func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// redirectBase resolves a Location header against the current base and returns
// the new "scheme://host" base (no path), or "" when it can't or is same-origin.
func redirectBase(base, loc string) string {
	if loc == "" {
		return ""
	}
	b, err := neturl.Parse(base)
	if err != nil {
		return ""
	}
	u, err := b.Parse(loc) // handles absolute or relative Location
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host, "/")
}

// RegisterRequest is the body for POST /api/gateways/register.
type RegisterRequest struct {
	Type    string `json:"type"`
	Version string `json:"version"`
	Host    string `json:"host"`
}

// Register announces this gateway to FrostTak.
func (c *Client) Register(ctx context.Context, version, host string) error {
	body, _ := json.Marshal(RegisterRequest{Type: "meshtastic", Version: version, Host: host})
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/register", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("register: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// UpdateInfo is the optional self-update instruction the server returns with
// the config. The server resolves the target release (per-gateway pin or the
// global "track latest") for our arch and supplies the exact binary URL plus
// the SHA256 we MUST verify before installing. Nil/empty Version = no update.
type UpdateInfo struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// configEnvelope is the GET /api/gateways/config response shape:
// {"config": {...}, "update": {...}|null, "refresh", "restartService",
// "restartHost": bool}. A bare config object (no envelope) is tolerated for
// version skew with older servers.
type configEnvelope struct {
	Config         json.RawMessage `json:"config"`
	Update         *UpdateInfo     `json:"update"`
	Refresh        bool            `json:"refresh"`
	RestartService bool            `json:"restartService"`
	RestartHost    bool            `json:"restartHost"`
}

// PollResult is GetConfig's result: the resolved config plus any one-shot
// admin commands (self-update, re-handshake, restart) picked up this poll.
type PollResult struct {
	Config         config.Remote
	Update         *UpdateInfo
	Refresh        bool // re-run the handshake (fresh channels/PSKs/radio config)
	RestartService bool // exit; systemd relaunches us
	RestartHost    bool // reboot the host (privileged sibling unit, see meshtastic docs)
	Found          bool
}

// GetConfig fetches this gateway's remote config plus any pending one-shot
// admin command. A 404 or empty body yields PollResult{Config: Defaults()}
// with everything else zero.
func (c *Client) GetConfig(ctx context.Context) (PollResult, error) {
	code, resp, err := c.do(ctx, http.MethodGet, "/api/gateways/config", "", nil)
	if err != nil {
		return PollResult{Config: config.Defaults()}, err
	}
	if code == http.StatusNotFound {
		return PollResult{Config: config.Defaults()}, nil
	}
	if code < 200 || code >= 300 {
		return PollResult{Config: config.Defaults()}, fmt.Errorf("config: HTTP %d: %s", code, truncate(resp))
	}
	trimmed := strings.TrimSpace(string(resp))
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return PollResult{Config: config.Defaults()}, nil
	}

	var env configEnvelope
	if err := json.Unmarshal(resp, &env); err != nil {
		return PollResult{Config: config.Defaults()}, fmt.Errorf("config: parse: %w", err)
	}
	cmds := PollResult{Update: env.Update, Refresh: env.Refresh, RestartService: env.RestartService, RestartHost: env.RestartHost}
	// Tolerate a bare config object from an older server (no "config" key).
	cfgBytes := env.Config
	if len(cfgBytes) == 0 {
		cfgBytes = resp
	}
	ct := strings.TrimSpace(string(cfgBytes))
	if ct == "" || ct == "{}" || ct == "null" {
		cmds.Config = config.Defaults()
		return cmds, nil
	}
	var r config.Remote
	if err := json.Unmarshal(cfgBytes, &r); err != nil {
		cmds.Config = config.Defaults()
		return cmds, fmt.Errorf("config: parse: %w", err)
	}
	r.ApplyDefaults()
	cmds.Config = r
	cmds.Found = true
	return cmds, nil
}

// ChannelInfo mirrors meshtastic.ChannelInfo for the heartbeat payload: one of
// the locally-connected node's configured channels, as read from the node
// itself (not pushed to it) during the handshake config dump.
type ChannelInfo struct {
	Index           int32  `json:"index"`
	Name            string `json:"name"`
	Role            string `json:"role"`
	PSK             string `json:"psk,omitempty"` // base64
	UplinkEnabled   bool   `json:"uplinkEnabled"`
	DownlinkEnabled bool   `json:"downlinkEnabled"`
}

// HeartbeatDetail is the nested detail object in a heartbeat.
type HeartbeatDetail struct {
	Connection string        `json:"connection"`
	Nodes      int           `json:"nodes"`
	Connected  bool          `json:"connected"`
	LastError  string        `json:"lastError,omitempty"`
	Update     string        `json:"update,omitempty"` // self-update progress/last-error, for the admin UI
	Channels   []ChannelInfo `json:"channels,omitempty"`
	// RadioConfig is the node's raw Config/ModuleConfig dump, generically
	// decoded (field numbers, not names — see meshtastic.DecodeUnknown).
	// Stored and rendered read-only in the admin UI for debugging.
	RadioConfig map[string]any `json:"radioConfig,omitempty"`
}

type heartbeatRequest struct {
	Status  string          `json:"status"`
	Version string          `json:"version"`
	Detail  HeartbeatDetail `json:"detail"`
}

// Heartbeat reports liveness + status to FrostTak.
func (c *Client) Heartbeat(ctx context.Context, version string, detail HeartbeatDetail) error {
	body, _ := json.Marshal(heartbeatRequest{Status: "online", Version: version, Detail: detail})
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/heartbeat", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("heartbeat: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// PushLogs streams recent daemon log output to FrostTak for the admin "gateway
// logs" viewer. Authed by the same X-API-Key as the heartbeat, so the server
// resolves which gateway the lines belong to. Best-effort: a failure just means
// the viewer misses a window (the logs still go to local stderr/journald).
func (c *Client) PushLogs(ctx context.Context, logs []byte) error {
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/logs", "text/plain; charset=utf-8", logs)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("logs: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// ChatMessage is one FrostTak GeoChat message queued for relay onto the mesh.
// Id identifies this specific queue row server-side — Ack it back once it has
// actually been sent onto the radio. Index is the LOCAL channel index to send
// it on — FrostTak already resolved which of this gateway's MeshChannels
// bindings matches the message's channel identity, so the daemon doesn't
// need its own copy of that routing logic.
type ChatMessage struct {
	ID             string    `json:"id"`
	SenderCallsign string    `json:"senderCallsign"`
	Text           string    `json:"text"`
	SentAt         time.Time `json:"sentAt"`
	Index          int32     `json:"index"`
}

// PollChat fetches this gateway's PENDING chat-queue items (server-side,
// durable — see GatewayChatRelayService/GatewayEndpoints on FrostTak). Unlike
// the old since-cursor design, items stay queued until explicitly Acked, so a
// daemon restart or a disconnected radio never silently drops a message —
// it's just redelivered on the next poll.
func (c *Client) PollChat(ctx context.Context) ([]ChatMessage, error) {
	code, resp, err := c.do(ctx, http.MethodGet, "/api/gateways/chat", "", nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, nil
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("chat: HTTP %d: %s", code, truncate(resp))
	}
	var msgs []ChatMessage
	if err := json.Unmarshal(resp, &msgs); err != nil {
		return nil, fmt.Errorf("chat: parse: %w", err)
	}
	return msgs, nil
}

// AckChat confirms the given chat-queue items were actually sent onto the
// mesh radio — only then does FrostTak mark them delivered and stop
// redelivering them on future polls.
func (c *Client) AckChat(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	body, err := json.Marshal(struct {
		Ids []string `json:"ids"`
	}{Ids: ids})
	if err != nil {
		return err
	}
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/chat/ack", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("chat ack: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// InboundReport is one mesh text frame the daemon forwards for the server to
// bridge (or log the drop of) and audit. Mirrors GatewayInboundRequest.
type InboundReport struct {
	Index     int32   `json:"index"`
	Text      string  `json:"text"`
	NodeId    string  `json:"nodeId"`
	ShortName string  `json:"shortName"`
	Lat       float64 `json:"lat"`
	Lon       float64 `json:"lon"`
	HasPos    bool    `json:"hasPos"`
	Snr       float32 `json:"snr"`
	Rssi      int     `json:"rssi"`
	Hops      int     `json:"hops"`
	// MessageType is the kind of mesh traffic: chat | position | nodeinfo |
	// telemetry | unknown. Empty defaults to chat server-side.
	MessageType string `json:"messageType,omitempty"`
	// PacketId is the Meshtastic packet id (as a string), for proof-of-delivery correlation.
	PacketId string `json:"packetId,omitempty"`
	// AuditOnly marks a non-bridged / already-handled event recorded for the
	// full in/out audit; the server logs it without re-bridging.
	AuditOnly bool `json:"auditOnly,omitempty"`
	// Bridged + Outcome + Detail report what happened on a bridged event.
	Bridged     bool   `json:"bridged,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
	Detail      string `json:"detail,omitempty"`
	CotUid      string `json:"cotUid,omitempty"`
	Channel     string `json:"channel,omitempty"`
	OutChannels string `json:"outChannels,omitempty"`
	// NodeNum is the raw Meshtastic node number (string) for central node DB.
	NodeNum string `json:"nodeNum,omitempty"`
	// HwModel + Role + PublicKey learn the node identity for central node DB + redistribution.
	HwModel   string   `json:"hwModel,omitempty"`
	Role      string   `json:"role,omitempty"`
	PublicKey string   `json:"publicKey,omitempty"`
	Alt       *float64 `json:"alt,omitempty"`
	Battery   *int     `json:"battery,omitempty"`
}

// ReportInbound forwards one received mesh text frame to the server, which owns
// all bridging policy (channel routing, scoping, audit). Returns the outcome so
// the daemon can log locally whether it bridged.
//
// The server claims each report by packet id, so a transient failure (server
// restart, SQLite lock, 5xx) is safe to retry and keeps a brief hiccup from
// silently dropping mesh chat. Auth/validation failures (4xx except 429) are
// permanent and returned immediately.
func (c *Client) ReportInbound(ctx context.Context, r InboundReport) (string, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return "", err
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt) * 400 * time.Millisecond):
			}
		}

		code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/inbound", "application/json", body)
		if err != nil {
			lastErr = err
			continue
		}
		if code >= 200 && code < 300 {
			var out struct {
				Outcome string `json:"outcome"`
			}
			_ = json.Unmarshal(resp, &out)
			return out.Outcome, nil
		}

		lastErr = fmt.Errorf("inbound: HTTP %d: %s", code, truncate(resp))
		if code < 500 && code != http.StatusTooManyRequests {
			return "", lastErr
		}
	}

	return "", lastErr
}

// MeshNode is one entry in the server's central Meshtastic node database,
// returned for redistribution to every gateway. Mirrors MeshtasticNode.
type MeshNode struct {
	Id              string   `json:"id"`
	NodeNum         string   `json:"nodeNum"`
	LongName        string   `json:"longName"`
	ShortName       string   `json:"shortName"`
	HwModel         string   `json:"hwModel"`
	Role            string   `json:"role"`
	PublicKey       string   `json:"publicKey"`
	Lat             *float64 `json:"lat"`
	Lon             *float64 `json:"lon"`
	Alt             *float64 `json:"alt"`
	Battery         *int     `json:"battery"`
	Snr             *float32 `json:"snr"`
	Rssi            *int     `json:"rssi"`
	SourceGatewayId string   `json:"sourceGatewayId"`
}

// MeshNodes fetches the full shared Meshtastic node DB for redistribution.
func (c *Client) MeshNodes(ctx context.Context) ([]MeshNode, error) {
	code, resp, err := c.do(ctx, http.MethodGet, "/api/gateways/mesh-nodes", "", nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, nil
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("mesh-nodes: HTTP %d: %s", code, truncate(resp))
	}
	var nodes []MeshNode
	if err := json.Unmarshal(resp, &nodes); err != nil {
		return nil, fmt.Errorf("mesh-nodes: parse: %w", err)
	}
	return nodes, nil
}

// MeshKey is one channel PSK held by the server (urlsafe-base64, as stored on
// the OTS Meshtastic channel row). Name is the channel identity the key was
// learned under; it is only used to attribute a decrypted frame, never to
// derive the key.
type MeshKey struct {
	Name string `json:"name"`
	Psk  string `json:"psk"`
}

// MeshKeys fetches every channel PSK the server holds. The daemon uses these
// to open frames its own radio could not decrypt (a channel configured on
// another gateway/network), falling back only after its local channel keys.
func (c *Client) MeshKeys(ctx context.Context) ([]MeshKey, error) {
	code, resp, err := c.do(ctx, http.MethodGet, "/api/gateways/mesh-keys", "", nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusNotFound {
		return nil, nil
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("mesh-keys: HTTP %d: %s", code, truncate(resp))
	}
	var out struct {
		Channels []MeshKey `json:"channels"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, fmt.Errorf("mesh-keys: parse: %w", err)
	}
	return out.Channels, nil
}

// DeliveryResult is one radio-level ACK/NAK for a previously-sent outbound
// message (Id is the queue item id). Mirrors GatewayChatDeliveryResult.
type DeliveryResult struct {
	Id     string `json:"id"`
	Ack    bool   `json:"ack"`
	Reason string `json:"reason,omitempty"`
}

// ReportDelivery reports mesh ROUTING ACK/NAK results so the server can mark
// outbound messages acked (end-to-end proof) or failed.
func (c *Client) ReportDelivery(ctx context.Context, results []DeliveryResult) error {
	if len(results) == 0 {
		return nil
	}
	body, err := json.Marshal(struct {
		Results []DeliveryResult `json:"results"`
	}{Results: results})
	if err != nil {
		return err
	}
	code, resp, err := c.do(ctx, http.MethodPost, "/api/gateways/chat/delivery", "application/json", body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("delivery: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// PostCoT submits a raw CoT XML event to the ingest endpoint. The server
// derives the channel from the API-key principal's grants.
func (c *Client) PostCoT(ctx context.Context, xml string) error {
	code, resp, err := c.do(ctx, http.MethodPost, "/api/cot", "application/xml", []byte(xml))
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("cot: HTTP %d: %s", code, truncate(resp))
	}
	return nil
}

// goArch maps the Go runtime arch to the release asset suffix published by CI
// (ft-cot-gateway-linux-<suffix>). Empty means there's no matching asset, so
// self-update is disabled for this build.
func goArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	case "arm":
		return "armv7"
	default:
		return ""
	}
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}
