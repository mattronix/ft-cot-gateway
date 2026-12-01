package meshtastic

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// buildFromRadioPacket hand-encodes a FromRadio{packet:MeshPacket{...}} for a
// round-trip decode test.
func TestDecodePositionPacket(t *testing.T) {
	// Position{ latitude_i=511234567, longitude_i=41234567, altitude=12 }
	var pos []byte
	pos = protowire.AppendTag(pos, 1, protowire.Fixed32Type)
	pos = protowire.AppendFixed32(pos, uint32(int32(511234567)))
	pos = protowire.AppendTag(pos, 2, protowire.Fixed32Type)
	pos = protowire.AppendFixed32(pos, uint32(int32(41234567)))
	pos = protowire.AppendTag(pos, 3, protowire.VarintType)
	pos = protowire.AppendVarint(pos, 12)

	// Data{ portnum=POSITION_APP, payload=pos }
	var data []byte
	data = protowire.AppendTag(data, 1, protowire.VarintType)
	data = protowire.AppendVarint(data, PortNumPosition)
	data = protowire.AppendTag(data, 2, protowire.BytesType)
	data = protowire.AppendBytes(data, pos)

	// MeshPacket{ from=0xa4c138b4, decoded=data }
	var mp []byte
	mp = protowire.AppendTag(mp, 1, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, 0xa4c138b4)
	mp = protowire.AppendTag(mp, 4, protowire.BytesType)
	mp = protowire.AppendBytes(mp, data)

	// FromRadio{ packet=mp }
	var fr []byte
	fr = protowire.AppendTag(fr, 2, protowire.BytesType)
	fr = protowire.AppendBytes(fr, mp)

	got, err := UnmarshalFromRadio(fr)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Packet == nil || got.Packet.Decoded == nil {
		t.Fatal("missing packet/decoded")
	}
	if got.Packet.From != 0xa4c138b4 {
		t.Errorf("from = %08x, want a4c138b4", got.Packet.From)
	}
	if got.Packet.Decoded.Portnum != PortNumPosition {
		t.Errorf("portnum = %d, want %d", got.Packet.Decoded.Portnum, PortNumPosition)
	}
	p, err := unmarshalPosition(got.Packet.Decoded.Payload)
	if err != nil {
		t.Fatalf("position: %v", err)
	}
	if p.LatitudeI != 511234567 || p.LongitudeI != 41234567 || p.Altitude != 12 {
		t.Errorf("position decoded wrong: %+v", p)
	}
	if NodeID(got.Packet.From) != "!a4c138b4" {
		t.Errorf("node id = %s", NodeID(got.Packet.From))
	}
}

func TestDecodeMeshPacketIdAndEncrypted(t *testing.T) {
	ct := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}

	// MeshPacket{ from=0x3364d558, channel=0x64 (hash), encrypted=ct,
	//             id=0x92fdf1bc (fixed32) }
	var mp []byte
	mp = protowire.AppendTag(mp, 1, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, 0x3364d558)
	mp = protowire.AppendTag(mp, 3, protowire.VarintType)
	mp = protowire.AppendVarint(mp, 0x64)
	mp = protowire.AppendTag(mp, 5, protowire.BytesType)
	mp = protowire.AppendBytes(mp, ct)
	mp = protowire.AppendTag(mp, 6, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, 0x92fdf1bc)

	got, err := unmarshalMeshPacket(mp)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ID != 0x92fdf1bc {
		t.Fatalf("id = %08x, want 92fdf1bc", got.ID)
	}
	if !bytes.Equal(got.Encrypted, ct) {
		t.Fatalf("encrypted = %x, want %x", got.Encrypted, ct)
	}
	if got.Channel != 0x64 || got.ChannelIndex != -1 {
		t.Fatalf("channel = %d index = %d, want hash 0x64 and index -1", got.Channel, got.ChannelIndex)
	}
	if got.Decoded != nil {
		t.Fatalf("decoded = %+v, want nil for an encrypted frame", got.Decoded)
	}
}

func TestDecodeChannel(t *testing.T) {
	psk := []byte{0x01, 0x02, 0x03, 0x04}

	// ChannelSettings{ psk=psk, name="LongFast", uplink_enabled=true }
	var settings []byte
	settings = protowire.AppendTag(settings, 2, protowire.BytesType)
	settings = protowire.AppendBytes(settings, psk)
	settings = protowire.AppendTag(settings, 3, protowire.BytesType)
	settings = protowire.AppendBytes(settings, []byte("LongFast"))
	settings = protowire.AppendTag(settings, 5, protowire.VarintType)
	settings = protowire.AppendVarint(settings, 1)

	// Channel{ index=0, settings=settings, role=PRIMARY }
	var ch []byte
	ch = protowire.AppendTag(ch, 1, protowire.VarintType)
	ch = protowire.AppendVarint(ch, 0)
	ch = protowire.AppendTag(ch, 2, protowire.BytesType)
	ch = protowire.AppendBytes(ch, settings)
	ch = protowire.AppendTag(ch, 3, protowire.VarintType)
	ch = protowire.AppendVarint(ch, ChannelRolePrimary)

	// FromRadio{ channel=ch }
	var fr []byte
	fr = protowire.AppendTag(fr, 10, protowire.BytesType)
	fr = protowire.AppendBytes(fr, ch)

	got, err := UnmarshalFromRadio(fr)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Channel == nil || got.Channel.Settings == nil {
		t.Fatal("missing channel/settings")
	}
	if got.Channel.Index != 0 {
		t.Errorf("index = %d, want 0", got.Channel.Index)
	}
	if got.Channel.Role != ChannelRolePrimary {
		t.Errorf("role = %d, want %d", got.Channel.Role, ChannelRolePrimary)
	}
	if got.Channel.Settings.Name != "LongFast" {
		t.Errorf("name = %q, want LongFast", got.Channel.Settings.Name)
	}
	if string(got.Channel.Settings.PSK) != string(psk) {
		t.Errorf("psk = %x, want %x", got.Channel.Settings.PSK, psk)
	}
	if !got.Channel.Settings.UplinkEnabled {
		t.Error("uplinkEnabled = false, want true")
	}
	if got.Channel.Settings.DownlinkEnabled {
		t.Error("downlinkEnabled = true, want false")
	}
}

// A non-fixed32 wire type for MeshPacket.id (field 6) makes real firmware
// reject the whole ToRadio as malformed ("wrong wire type") — regression
// guard for that bug.
func TestMeshPacketMarshalIDIsFixed32(t *testing.T) {
	mp := &MeshPacket{To: 0xffffffff, ID: 0x12345678, Decoded: &Data{Portnum: PortNumTextMessage, Payload: []byte("hi")}}
	b := mp.Marshal()
	fields, err := wireFields(b)
	if err != nil {
		t.Fatalf("wireFields: %v", err)
	}
	var found bool
	for _, f := range fields {
		if f.num != 6 {
			continue
		}
		found = true
		if f.typ != protowire.Fixed32Type {
			t.Fatalf("id (field 6) wire type = %v, want Fixed32Type", f.typ)
		}
		if f.fix32 != 0x12345678 {
			t.Errorf("id = %#x, want 0x12345678", f.fix32)
		}
	}
	if !found {
		t.Fatal("field 6 (id) not present in marshaled MeshPacket")
	}
}

// Regression guard: unmarshalMeshPacket used to silently drop field 3
// (channel), so every incoming packet read back as channel 0 regardless of
// which index it actually arrived on — breaking per-channel-index routing.
func TestMeshPacketUnmarshalChannel(t *testing.T) {
	mp := &MeshPacket{Channel: 3, Decoded: &Data{Portnum: PortNumTextMessage, Payload: []byte("hi")}}
	got, err := unmarshalMeshPacket(mp.Marshal())
	if err != nil {
		t.Fatalf("unmarshalMeshPacket: %v", err)
	}
	if got.Channel != 3 {
		t.Errorf("channel = %d, want 3", got.Channel)
	}
}

func TestDecodeUnknown(t *testing.T) {
	// A fake "lora config" sub-message: region=3 (varint), name="US" (string).
	var inner []byte
	inner = protowire.AppendTag(inner, 1, protowire.VarintType)
	inner = protowire.AppendVarint(inner, 3)
	inner = protowire.AppendTag(inner, 2, protowire.BytesType)
	inner = protowire.AppendBytes(inner, []byte("US"))

	// Config{ lora (field 6) = inner }
	var cfg []byte
	cfg = protowire.AppendTag(cfg, 6, protowire.BytesType)
	cfg = protowire.AppendBytes(cfg, inner)

	got := DecodeUnknown(cfg)
	if got == nil {
		t.Fatal("DecodeUnknown returned nil")
	}
	nested, ok := got["6"].(map[string]any)
	if !ok {
		t.Fatalf("got[6] = %#v, want nested map", got["6"])
	}
	if nested["1"] != uint64(3) {
		t.Errorf("nested[1] = %#v, want 3", nested["1"])
	}
	if nested["2"] != "US" {
		t.Errorf("nested[2] = %#v, want \"US\"", nested["2"])
	}
}

func TestFramingRoundTrip(t *testing.T) {
	payload := []byte{0x08, 0x96, 0x01} // arbitrary protobuf bytes
	var buf bytes.Buffer
	if err := writeFrame(&buf, payload); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	// Prepend stray firmware-debug noise that must be skipped by the scanner.
	stream := append([]byte("INFO boot ok\n"), buf.Bytes()...)
	fr := newFrameReader(bytes.NewReader(stream), nil)
	got, err := fr.readFrame()
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("payload = %x, want %x", got, payload)
	}
}
