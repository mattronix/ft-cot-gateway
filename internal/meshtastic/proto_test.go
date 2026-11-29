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
