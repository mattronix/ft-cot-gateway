package meshtastic

// Minimal hand-written protobuf (de)serialization for the Meshtastic stream
// protocol. We intentionally avoid depending on an unstable third-party
// Meshtastic client, and the official pre-generated buf.build bindings are not
// reachable in every build environment. Instead we decode/encode only the
// handful of fields the gateway needs, using the low-level wire helpers from
// google.golang.org/protobuf/encoding/protowire.
//
// Field numbers mirror the official meshtastic .proto definitions.

import (
	"encoding/base64"
	"math"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
)

// PortNum values (subset we care about).
const (
	PortNumUnknown     = 0
	PortNumTextMessage = 1  // TEXT_MESSAGE_APP
	PortNumPosition    = 3  // POSITION_APP
	PortNumNodeInfo    = 4  // NODEINFO_APP
	PortNumRouting     = 5  // ROUTING_APP — carries ACK/NAK for a sent packet
	PortNumTelemetry   = 67 // TELEMETRY_APP

	// broadcastNodeNum is MeshPacket.to for a channel broadcast. Anything else
	// is a direct message to one node (PKI-encrypted when it leaves the radio).
	broadcastNodeNum = 0xffffffff
)

// ----- outbound -----

// ToRadio is the message we send to the node.
type ToRadio struct {
	WantConfigID *uint32     // field 3
	Packet       *MeshPacket // field 1
	Heartbeat    bool        // field 7 (empty Heartbeat message)
}

func (t *ToRadio) Marshal() []byte {
	var b []byte
	if t.Packet != nil {
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendBytes(b, t.Packet.Marshal())
	}
	if t.WantConfigID != nil {
		b = protowire.AppendTag(b, 3, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(*t.WantConfigID))
	}
	if t.Heartbeat {
		b = protowire.AppendTag(b, 7, protowire.BytesType)
		b = protowire.AppendBytes(b, nil)
	}
	return b
}

// ----- inbound -----

// FromRadio is a message received from the node.
type FromRadio struct {
	ID               uint32      // field 1
	Packet           *MeshPacket // field 2
	MyInfo           *MyNodeInfo // field 3
	NodeInfo         *NodeInfo   // field 4
	ConfigCompleteID *uint32     // field 7
	ConfigRaw        []byte      // field 5 (Config, one sub-message per handshake message)
	ModuleConfigRaw  []byte      // field 9 (ModuleConfig, ditto)
	Channel          *Channel    // field 10
}

func UnmarshalFromRadio(data []byte) (*FromRadio, error) {
	fr := &FromRadio{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.VarintType {
				fr.ID = uint32(f.varint)
			}
		case 2:
			if f.typ == protowire.BytesType {
				mp, err := unmarshalMeshPacket(f.bytes)
				if err != nil {
					return nil, err
				}
				fr.Packet = mp
			}
		case 3:
			if f.typ == protowire.BytesType {
				mi, err := unmarshalMyNodeInfo(f.bytes)
				if err != nil {
					return nil, err
				}
				fr.MyInfo = mi
			}
		case 4:
			if f.typ == protowire.BytesType {
				ni, err := unmarshalNodeInfo(f.bytes)
				if err != nil {
					return nil, err
				}
				fr.NodeInfo = ni
			}
		case 7:
			if f.typ == protowire.VarintType {
				v := uint32(f.varint)
				fr.ConfigCompleteID = &v
			}
		case 10:
			if f.typ == protowire.BytesType {
				ch, err := unmarshalChannel(f.bytes)
				if err != nil {
					return nil, err
				}
				fr.Channel = ch
			}
		case 5:
			if f.typ == protowire.BytesType {
				fr.ConfigRaw = f.bytes
			}
		case 9:
			if f.typ == protowire.BytesType {
				fr.ModuleConfigRaw = f.bytes
			}
		}
	}
	return fr, nil
}

// MyNodeInfo, field: my_node_num = 1.
type MyNodeInfo struct {
	MyNodeNum uint32
}

func unmarshalMyNodeInfo(data []byte) (*MyNodeInfo, error) {
	mi := &MyNodeInfo{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if f.num == 1 && f.typ == protowire.VarintType {
			mi.MyNodeNum = uint32(f.varint)
		}
	}
	return mi, nil
}

// NodeInfo: num = 1 (uint32), user = 2 (User), position = 3 (Position).
type NodeInfo struct {
	Num      uint32
	User     *User
	Position *Position
}

func unmarshalNodeInfo(data []byte) (*NodeInfo, error) {
	ni := &NodeInfo{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.VarintType {
				ni.Num = uint32(f.varint)
			}
		case 2:
			if f.typ == protowire.BytesType {
				u, err := unmarshalUser(f.bytes)
				if err != nil {
					return nil, err
				}
				ni.User = u
			}
		case 3:
			if f.typ == protowire.BytesType {
				p, err := unmarshalPosition(f.bytes)
				if err != nil {
					return nil, err
				}
				ni.Position = p
			}
		}
	}
	return ni, nil
}

// User: id=1, long_name=2, short_name=3, macaddr=4, hw_model=5 (enum),
// is_licensed=6, role=7 (enum), public_key=8, is_unmessagable=9.
type User struct {
	ID        string
	LongName  string
	ShortName string
	HwModel   int32
	Role      int32
	PublicKey []byte
}

// MarshalUser encodes a User protobuf (for NODEINFO re-announcement).
func (u *User) MarshalUser() []byte {
	var b []byte
	if u.ID != "" {
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendString(b, u.ID)
	}
	if u.LongName != "" {
		b = protowire.AppendTag(b, 2, protowire.BytesType)
		b = protowire.AppendString(b, u.LongName)
	}
	if u.ShortName != "" {
		b = protowire.AppendTag(b, 3, protowire.BytesType)
		b = protowire.AppendString(b, u.ShortName)
	}
	if u.HwModel != 0 {
		b = protowire.AppendTag(b, 5, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(u.HwModel))
	}
	if u.Role != 0 {
		b = protowire.AppendTag(b, 7, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(u.Role))
	}
	if len(u.PublicKey) > 0 {
		b = protowire.AppendTag(b, 8, protowire.BytesType)
		b = protowire.AppendBytes(b, u.PublicKey)
	}
	return b
}

func unmarshalUser(data []byte) (*User, error) {
	u := &User{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.typ {
		case protowire.BytesType:
			switch f.num {
			case 1:
				u.ID = string(f.bytes)
			case 2:
				u.LongName = string(f.bytes)
			case 3:
				u.ShortName = string(f.bytes)
			case 8:
				u.PublicKey = append([]byte(nil), f.bytes...)
			}
		case protowire.VarintType:
			switch f.num {
			case 5:
				u.HwModel = int32(f.varint)
			case 7:
				u.Role = int32(f.varint)
			}
		}
	}
	return u, nil
}

// Channel.Role values.
const (
	ChannelRoleDisabled  = 0
	ChannelRolePrimary   = 1
	ChannelRoleSecondary = 2
)

// Channel: index = 1 (int32), settings = 2 (ChannelSettings), role = 3 (enum).
// Sent once per configured channel during the config-dump handshake (field 10
// of FromRadio) — this is how the gateway learns which channels (and PSKs)
// the locally-connected node can actually decode.
type Channel struct {
	Index    int32
	Settings *ChannelSettings
	Role     int32
}

func unmarshalChannel(data []byte) (*Channel, error) {
	ch := &Channel{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.VarintType {
				ch.Index = int32(f.varint)
			}
		case 2:
			if f.typ == protowire.BytesType {
				s, err := unmarshalChannelSettings(f.bytes)
				if err != nil {
					return nil, err
				}
				ch.Settings = s
			}
		case 3:
			if f.typ == protowire.VarintType {
				ch.Role = int32(f.varint)
			}
		}
	}
	return ch, nil
}

// ChannelSettings: psk = 2 (bytes), name = 3 (string), uplink_enabled = 5
// (bool), downlink_enabled = 6 (bool).
type ChannelSettings struct {
	PSK             []byte
	Name            string
	UplinkEnabled   bool
	DownlinkEnabled bool
}

func unmarshalChannelSettings(data []byte) (*ChannelSettings, error) {
	s := &ChannelSettings{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 2:
			if f.typ == protowire.BytesType {
				s.PSK = f.bytes
			}
		case 3:
			if f.typ == protowire.BytesType {
				s.Name = string(f.bytes)
			}
		case 5:
			if f.typ == protowire.VarintType {
				s.UplinkEnabled = f.varint != 0
			}
		case 6:
			if f.typ == protowire.VarintType {
				s.DownlinkEnabled = f.varint != 0
			}
		}
	}
	return s, nil
}

// Position: latitude_i = 1 (sfixed32), longitude_i = 2 (sfixed32),
// altitude = 3 (int32).
type Position struct {
	LatitudeI  int32
	LongitudeI int32
	Altitude   int32
	HasLat     bool
	HasLon     bool
	HasAlt     bool
}

// MarshalPosition encodes a Position protobuf (mesh→mesh relay).
// Meshtastic: latitude_i=1 (sfixed32, 1e7), longitude_i=2 (sfixed32, 1e7),
// altitude=3 (int32). lat/lon are degrees; alt meters.
func MarshalPosition(lat, lon, alt float64, hasAlt bool) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.Fixed32Type)
	b = protowire.AppendFixed32(b, uint32(int32(lat*1e7)))
	b = protowire.AppendTag(b, 2, protowire.Fixed32Type)
	b = protowire.AppendFixed32(b, uint32(int32(lon*1e7)))
	if hasAlt {
		b = protowire.AppendTag(b, 3, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(int64(alt)))
	}
	return b
}

func unmarshalPosition(data []byte) (*Position, error) {
	p := &Position{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.Fixed32Type {
				p.LatitudeI = int32(f.fix32)
				p.HasLat = true
			}
		case 2:
			if f.typ == protowire.Fixed32Type {
				p.LongitudeI = int32(f.fix32)
				p.HasLon = true
			}
		case 3:
			if f.typ == protowire.VarintType {
				p.Altitude = int32(f.varint)
				p.HasAlt = true
			}
		}
	}
	return p, nil
}

// MeshPacket: from = 1 (fixed32), to = 2 (fixed32), channel = 3 (uint32),
// decoded = 4 (Data), encrypted = 5 (bytes), id = 6 (fixed32 — NOT varint; a
// wrong wire type here makes the firmware reject the whole ToRadio as
// malformed), rx_snr = 8 (float), hop_limit = 9 (uint32), want_ack = 10
// (bool), rx_rssi = 12 (int32).
type MeshPacket struct {
	From      uint32
	To        uint32
	Decoded   *Data
	Encrypted []byte // field 5 — set when the radio could not decrypt the frame
	RxSnr     float32
	HopLimit  uint32
	RxRssi    int32

	// fields used when sending text back to the mesh (unused by gateway core)
	Channel uint32
	ID      uint32
	// WantAck asks the firmware to return a ROUTING-app ACK/NAK (correlated by
	// our packet id) once the message is delivered (or fails) — our proof of
	// delivery onto the mesh.
	WantAck bool

	// ChannelIndex is the LOCAL channel index a packet arrived on. For frames
	// the radio decrypted it is just field 3; for frames WE decrypted it is
	// the keyring entry's radio index (-1 when the key did not come from this
	// radio's own channel list). Field 3 on an undecrypted frame is the
	// one-byte channel HASH, not an index, so callers must use this instead.
	ChannelIndex int32
	// ChannelName is the Meshtastic channel name the packet decoded on (from
	// the radio's channel list or the server key that opened it). It lets the
	// server resolve a binding when the receiving radio does not itself have
	// that channel configured at all.
	ChannelName string
}

func (m *MeshPacket) Marshal() []byte {
	var b []byte
	if m.From != 0 {
		b = protowire.AppendTag(b, 1, protowire.Fixed32Type)
		b = protowire.AppendFixed32(b, m.From)
	}
	if m.To != 0 {
		b = protowire.AppendTag(b, 2, protowire.Fixed32Type)
		b = protowire.AppendFixed32(b, m.To)
	}
	if m.Channel != 0 {
		b = protowire.AppendTag(b, 3, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(m.Channel))
	}
	if m.Decoded != nil {
		b = protowire.AppendTag(b, 4, protowire.BytesType)
		b = protowire.AppendBytes(b, m.Decoded.Marshal())
	}
	if m.ID != 0 {
		b = protowire.AppendTag(b, 6, protowire.Fixed32Type)
		b = protowire.AppendFixed32(b, m.ID)
	}
	if m.WantAck {
		b = protowire.AppendTag(b, 10, protowire.VarintType)
		b = protowire.AppendVarint(b, 1)
	}
	return b
}

// RoutingError decodes a ROUTING-app payload's error_reason (field 3, varint).
// 0 (NONE) means the firmware is acknowledging delivery; non-zero is a failure
// code. The second return is false when the payload carries no error_reason
// (e.g. a route-discovery packet, not an ACK/NAK), which we ignore.
func RoutingError(payload []byte) (int32, bool) {
	fields, err := wireFields(payload)
	if err != nil {
		return 0, false
	}
	for _, f := range fields {
		if f.num == 3 && f.typ == protowire.VarintType {
			return int32(f.varint), true
		}
	}
	return 0, false
}

// RoutingErrorName maps the Routing.Error enum to a short reason string for the
// delivery audit (only the codes we're likely to surface; others fall through).
func RoutingErrorName(code int32) string {
	switch code {
	case 0:
		return "ok"
	case 1:
		return "no route"
	case 2:
		return "got nak"
	case 3:
		return "timeout"
	case 4:
		return "no interface"
	case 5:
		return "max retransmit"
	case 6:
		return "no channel"
	case 7:
		return "too large"
	case 8:
		return "no response"
	case 9:
		return "duty cycle limit"
	default:
		return "error " + strconv.Itoa(int(code))
	}
}

func unmarshalMeshPacket(data []byte) (*MeshPacket, error) {
	m := &MeshPacket{ChannelIndex: -1}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.Fixed32Type {
				m.From = f.fix32
			}
		case 2:
			if f.typ == protowire.Fixed32Type {
				m.To = f.fix32
			}
		case 3:
			// On a DECODED packet this is the channel INDEX the radio
			// locally matched (it already resolved which of its own
			// channels decrypted it before handing the packet up to us).
			// On an ENCRYPTED packet it is the one-byte channel HASH —
			// only meaningful once we successfully decrypt it ourselves.
			if f.typ == protowire.VarintType {
				m.Channel = uint32(f.varint)
			}
		case 4:
			if f.typ == protowire.BytesType {
				d, err := unmarshalData(f.bytes)
				if err != nil {
					return nil, err
				}
				m.Decoded = d
			}
		case 5:
			if f.typ == protowire.BytesType {
				m.Encrypted = f.bytes
			}
		case 6:
			// The packet id is fixed32 (not varint). Parsing it is essential:
			// it is the server's idempotency key for inbound frames. Leaving
			// it unset made every retransmission AND every later message from
			// the same node share id 0, so the server deduplicated real chat.
			if f.typ == protowire.Fixed32Type {
				m.ID = f.fix32
			}
		case 8:
			if f.typ == protowire.Fixed32Type {
				m.RxSnr = math.Float32frombits(f.fix32)
			}
		case 9:
			if f.typ == protowire.VarintType {
				m.HopLimit = uint32(f.varint)
			}
		case 12:
			if f.typ == protowire.VarintType {
				m.RxRssi = int32(f.varint)
			}
		}
	}
	if m.Decoded != nil {
		m.ChannelIndex = int32(m.Channel)
	}
	return m, nil
}

// Data: portnum = 1 (enum/varint), payload = 2 (bytes), request_id = 6 (fixed32).
type Data struct {
	Portnum int32
	Payload []byte
	// RequestId is set on a ROUTING-app ACK/NAK and equals the id of the packet
	// being acknowledged — how we correlate a delivery result to what we sent.
	RequestId uint32
}

func (d *Data) Marshal() []byte {
	var b []byte
	if d.Portnum != 0 {
		b = protowire.AppendTag(b, 1, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(d.Portnum))
	}
	if len(d.Payload) > 0 {
		b = protowire.AppendTag(b, 2, protowire.BytesType)
		b = protowire.AppendBytes(b, d.Payload)
	}
	return b
}

func unmarshalData(data []byte) (*Data, error) {
	d := &Data{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		switch f.num {
		case 1:
			if f.typ == protowire.VarintType {
				d.Portnum = int32(f.varint)
			}
		case 2:
			if f.typ == protowire.BytesType {
				d.Payload = f.bytes
			}
		case 6:
			if f.typ == protowire.Fixed32Type {
				d.RequestId = f.fix32
			}
		}
	}
	return d, nil
}

// Telemetry: device_metrics = 1 (DeviceMetrics).
// DeviceMetrics: battery_level = 1 (uint32).
type Telemetry struct {
	BatteryLevel int
	HasBattery   bool
}

func UnmarshalTelemetry(data []byte) (*Telemetry, error) {
	t := &Telemetry{}
	fields, err := wireFields(data)
	if err != nil {
		return nil, err
	}
	for _, f := range fields {
		if f.num == 1 && f.typ == protowire.BytesType {
			dm, err := wireFields(f.bytes)
			if err != nil {
				return nil, err
			}
			for _, df := range dm {
				if df.num == 1 && df.typ == protowire.VarintType {
					t.BatteryLevel = int(df.varint)
					t.HasBattery = true
				}
			}
		}
	}
	return t, nil
}

// DecodeUnknown recursively decodes arbitrary protobuf bytes into a generic
// JSON-friendly map keyed by field number, for messages whose full schema
// isn't worth hand-mapping just to display it (Config/ModuleConfig have a
// large oneof-of-oneofs schema; this is enough to store/render them for
// debugging without replicating that schema here).
func DecodeUnknown(data []byte) map[string]any {
	fields, err := wireFields(data)
	if err != nil || len(fields) == 0 {
		return nil
	}
	out := map[string]any{}
	for _, f := range fields {
		key := strconv.Itoa(int(f.num))
		var val any
		switch f.typ {
		case protowire.VarintType:
			val = f.varint
		case protowire.Fixed32Type:
			val = f.fix32
		case protowire.Fixed64Type:
			val = f.fix64
		case protowire.BytesType:
			if nested := DecodeUnknown(f.bytes); nested != nil {
				val = nested
			} else if isPrintableASCII(f.bytes) {
				val = string(f.bytes)
			} else {
				val = base64.StdEncoding.EncodeToString(f.bytes)
			}
		default:
			continue
		}
		if existing, ok := out[key]; ok {
			if list, isList := existing.([]any); isList {
				out[key] = append(list, val)
			} else {
				out[key] = []any{existing, val}
			}
		} else {
			out[key] = val
		}
	}
	return out
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// ----- low level wire decoding -----

type wireField struct {
	num    protowire.Number
	typ    protowire.Type
	varint uint64
	fix32  uint32
	fix64  uint64
	bytes  []byte
}

func wireFields(b []byte) ([]wireField, error) {
	var out []wireField
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		f := wireField{num: num, typ: typ}
		switch typ {
		case protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			f.varint = v
			b = b[m:]
		case protowire.Fixed32Type:
			v, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			f.fix32 = v
			b = b[m:]
		case protowire.Fixed64Type:
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			f.fix64 = v
			b = b[m:]
		case protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			f.bytes = v
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			continue
		}
		out = append(out, f)
	}
	return out, nil
}
