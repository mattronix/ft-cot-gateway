package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Local is the tiny on-disk config written by the installer. It only tells the
// gateway how to reach the FrostTak server; all operational settings come from
// the server as a Remote config.
type Local struct {
	Server    string `yaml:"server"`
	APIKey    string `yaml:"apiKey"`
	GatewayID string `yaml:"gatewayId"`
}

// LoadLocal reads and validates the on-disk config.yaml.
func LoadLocal(path string) (*Local, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var c Local
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if c.Server == "" {
		return nil, fmt.Errorf("config: server is required")
	}
	if c.APIKey == "" {
		return nil, fmt.Errorf("config: apiKey is required")
	}
	return &c, nil
}

// MeshChannelBinding maps one local Meshtastic channel index to a FrostTak
// channel (the RBAC channel/team-colour the web admin already manages under
// Access → Channels) and which direction(s) relay across it. Replaces the
// old single fleet-wide MeshTxChannel/CotRoom pair, which could only ever
// bridge ONE mesh channel and had no way to disable relay on a specific
// index or to route by a shared channel identity across gateways — so chat
// on index 0 at one gateway never reliably reached index 0 at another
// unless they happened to agree on both index AND the (previously singular)
// cotRoom string.
type MeshChannelBinding struct {
	Index    int32  `json:"index"`
	Channel  string `json:"channel"`  // FrostTak channel/group name this index is bound to
	RelayIn  bool   `json:"relayIn"`  // mesh (this index) -> FrostTak channel
	RelayOut bool   `json:"relayOut"` // FrostTak channel -> mesh (this index)
}

// Remote is the operational config served by FrostTak at /api/gateways/config.
// Pointers / explicit "Has" handling is avoided; zero values are backfilled by
// ApplyDefaults so a 404/empty response still yields a usable config.
type Remote struct {
	Connection string  `json:"connection"` // "usb" | "tcp"
	DevicePath string  `json:"devicePath"` // e.g. /dev/ttyUSB0 ("" = auto)
	TCPHost    string  `json:"tcpHost"`    // for connection=="tcp"
	TCPPort    int     `json:"tcpPort"`    // default 4403
	Channel    *string `json:"channel"`    // informational; may be null
	// MeshChannels maps each bridged local channel index to a FrostTak
	// channel; a message's shared "channel" identity (not its raw index
	// number) is what gets translated across gateways. An index with no
	// entry here is never relayed in either direction.
	MeshChannels      []MeshChannelBinding `json:"meshChannels"`
	CallsignPrefix    string               `json:"callsignPrefix"`    // e.g. "MESH-"
	CotType           string               `json:"cotType"`           // e.g. "a-f-G-U-C"
	StaleSeconds      int                  `json:"staleSeconds"`      // PLI stale window
	HeartbeatSeconds  int                  `json:"heartbeatSeconds"`  // server heartbeat interval
	ConfigPollSeconds int                  `json:"configPollSeconds"` // remote-config poll interval
	ChatEnabled       bool                 `json:"chatEnabled"`       // master relay switch; per-index RelayIn/RelayOut still apply
	GroupName         string               `json:"groupName"`         // CoT __group name
	GroupRole         string               `json:"groupRole"`         // CoT __group role
	// Debug logs every decoded mesh frame (from/channel/portnum/length/
	// snr/rssi/hops) at the default log level — otherwise only text/position/
	// nodeinfo events get a line, making it hard to tell "nothing arrived"
	// from "something arrived and was silently dropped". Off by default: a
	// busy mesh would otherwise flood the daemon's pushed log.
	Debug bool `json:"debug"`
}

// Defaults returns the baseline config used when the server has nothing for
// us — in practice, only before this gateway has ever successfully reached
// FrostTak even once. Once it has, GatewayEndpoints.ResolveMeshConfig (FT-TAK
// repo, src/FrostTak.Api/GatewayEndpoints.cs) ALWAYS resolves a concrete,
// non-null meshChannels list server-side (gateway's own -> fleet default ->
// its own DaemonDefaultMeshChannels() hardcoded fallback), so this local copy
// is never consulted again. The {index:0, channel:"Cyan"} literal below MUST
// match DaemonDefaultMeshChannels() exactly — no shared source of truth
// exists across the two repos, so a change to one with the other forgotten
// only surfaces as "the pre-first-contact default briefly differs from the
// post-contact one," not a build/test failure.
func Defaults() Remote {
	return Remote{
		Connection:        "usb",
		DevicePath:        "", // auto-detect
		TCPHost:           "",
		TCPPort:           4403,
		Channel:           nil,
		MeshChannels:      []MeshChannelBinding{{Index: 0, Channel: "Cyan", RelayIn: true, RelayOut: true}},
		CallsignPrefix:    "MESH-",
		CotType:           "a-f-G-U-C",
		StaleSeconds:      300,
		HeartbeatSeconds:  30,
		ConfigPollSeconds: 60,
		ChatEnabled:       true,
		GroupName:         "Cyan",
		GroupRole:         "Team Member",
		Debug:             false,
	}
}

// ApplyDefaults backfills any zero-valued field from Defaults(). Booleans are
// intentionally not backfilled (false is a valid, intentional value) except
// that an entirely empty struct is assumed to mean "use defaults".
func (r *Remote) ApplyDefaults() {
	d := Defaults()
	if r.Connection == "" {
		r.Connection = d.Connection
	}
	if r.TCPPort == 0 {
		r.TCPPort = d.TCPPort
	}
	if r.CallsignPrefix == "" {
		r.CallsignPrefix = d.CallsignPrefix
	}
	if r.CotType == "" {
		r.CotType = d.CotType
	}
	if r.StaleSeconds == 0 {
		r.StaleSeconds = d.StaleSeconds
	}
	if r.HeartbeatSeconds == 0 {
		r.HeartbeatSeconds = d.HeartbeatSeconds
	}
	if r.ConfigPollSeconds == 0 {
		r.ConfigPollSeconds = d.ConfigPollSeconds
	}
	if r.GroupName == "" {
		r.GroupName = d.GroupName
	}
	if r.GroupRole == "" {
		r.GroupRole = d.GroupRole
	}
	// nil means the server omitted the field (older server / 404 defaults);
	// an explicit empty array means the admin disabled every binding and must
	// stay empty. Treating both as "missing" silently re-enabled channel 0.
	if r.MeshChannels == nil {
		r.MeshChannels = d.MeshChannels
	}
}

// ChannelFor returns the binding for a given local channel index, and
// whether one exists at all (an index with no binding is never relayed).
func (r *Remote) ChannelFor(index int32) (MeshChannelBinding, bool) {
	for _, b := range r.MeshChannels {
		if b.Index == index {
			return b, true
		}
	}
	return MeshChannelBinding{}, false
}

// ConnectionChanged reports whether the transport-affecting settings differ
// between two Remote configs (used to decide whether to reconnect the radio).
func ConnectionChanged(a, b Remote) bool {
	return a.Connection != b.Connection ||
		a.DevicePath != b.DevicePath ||
		a.TCPHost != b.TCPHost ||
		a.TCPPort != b.TCPPort
}
