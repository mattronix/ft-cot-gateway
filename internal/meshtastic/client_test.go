package meshtastic

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// recordingHandler captures the translated events Run emits.
type recordingHandler struct {
	texts chan TextEvent
}

func (h *recordingHandler) OnPosition(PositionEvent)   {}
func (h *recordingHandler) OnText(e TextEvent)         { h.texts <- e }
func (h *recordingHandler) OnDelivery(DeliveryEvent)   {}
func (h *recordingHandler) OnNodeInfo(NodeInfoEvent)   {}
func (h *recordingHandler) OnTelemetry(TelemetryEvent) {}

// fromRadioPacket wraps a MeshPacket in the FromRadio envelope the reader loop
// consumes.
func fromRadioPacket(mp []byte) []byte {
	var fr []byte
	fr = protowire.AppendTag(fr, 2, protowire.BytesType)
	return protowire.AppendBytes(fr, mp)
}

// meshPacketWithCiphertext builds the wire form of an encrypted MeshPacket.
// MeshPacket.Marshal deliberately cannot produce this (it is transmit-only and
// never sends ciphertext), so tests assemble it directly.
func meshPacketWithCiphertext(from, id uint32, channelHash uint8, ct []byte) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.Fixed32Type)
	b = protowire.AppendFixed32(b, from)
	b = protowire.AppendTag(b, 3, protowire.VarintType)
	b = protowire.AppendVarint(b, uint64(channelHash))
	b = protowire.AppendTag(b, 5, protowire.BytesType)
	b = protowire.AppendBytes(b, ct)
	b = protowire.AppendTag(b, 6, protowire.Fixed32Type)
	b = protowire.AppendFixed32(b, id)
	return b
}

// A frame the radio could not decrypt must still reach the text handler when
// the server held its PSK — with the server channel's name and no radio index,
// which is what lets the server bind it by name.
func TestRunDecryptsForeignFrameWithServerKey(t *testing.T) {
	const (
		name = "KGGALPHA"
		from = uint32(0x3364d558)
		id   = uint32(0x1234abcd)
		text = "hello from a foreign mesh"
	)
	key := []byte{
		0x8c, 0x9f, 0x2a, 0x11, 0x44, 0x76, 0x03, 0xd2,
		0x19, 0xaa, 0x5b, 0x6e, 0x40, 0xc3, 0x71, 0x0f,
		0x28, 0x9d, 0x63, 0x54, 0xb7, 0x02, 0xe1, 0x8a,
		0x35, 0xcd, 0x90, 0x4c, 0x71, 0x16, 0xfa, 0x23,
	}
	plain := (&Data{Portnum: PortNumTextMessage, Payload: []byte(text)}).Marshal()
	ct := encryptForTest(t, key, id, from, plain)

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()

	c := &Client{
		transport:    local,
		reader:       newFrameReader(local, nil),
		nodes:        make(map[uint32]*Node),
		channels:     make(map[int32]Channel),
		radioConfig:  make(map[string]any),
		moduleConfig: make(map[string]any),
	}
	c.SetServerChannels([]ServerChannel{{Name: name, PSK: key}})

	h := &recordingHandler{texts: make(chan TextEvent, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx, h) }()

	frame := fromRadioPacket(meshPacketWithCiphertext(from, id, channelHash(name, key), ct))
	if err := writeFrame(peer, frame); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	select {
	case ev := <-h.texts:
		if ev.Text != text {
			t.Fatalf("text = %q, want %q", ev.Text, text)
		}
		if ev.Channel != -1 {
			t.Fatalf("channel index = %d, want -1 for a server-only key", ev.Channel)
		}
		if ev.ChannelName != name {
			t.Fatalf("channel name = %q, want %q", ev.ChannelName, name)
		}
		if ev.PacketID != id {
			t.Fatalf("packet id = %08x, want %08x", ev.PacketID, id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("encrypted frame was not decrypted into a text event")
	}
}

// A frame the radio already decoded carries a channel INDEX; the name must be
// resolved from the local channel list so the server can bind it by name too.
// decodedMeshPacket is a plaintext channel frame as the radio hands it up.
func decodedMeshPacket(from, to, id uint32, text string) []byte {
	var mp []byte
	mp = protowire.AppendTag(mp, 1, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, from)
	mp = protowire.AppendTag(mp, 2, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, to)
	mp = protowire.AppendTag(mp, 3, protowire.VarintType)
	mp = protowire.AppendVarint(mp, 0)
	mp = protowire.AppendTag(mp, 4, protowire.BytesType)
	mp = protowire.AppendBytes(mp, (&Data{Portnum: PortNumTextMessage, Payload: []byte(text)}).Marshal())
	mp = protowire.AppendTag(mp, 6, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, id)
	return mp
}

// A text addressed to a single node is a PKI direct message, not channel chat.
// It must never be bridged onto the whole FrostTak channel.
func TestRunIgnoresDirectTextMessages(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()

	c := &Client{
		transport:    local,
		reader:       newFrameReader(local, nil),
		nodes:        make(map[uint32]*Node),
		channels:     make(map[int32]Channel),
		radioConfig:  make(map[string]any),
		moduleConfig: make(map[string]any),
	}
	const (
		from = uint32(0x3364d55a)
		mine = uint32(0x3364ce44) // addressed to this gateway: a DM
	)
	h := &recordingHandler{texts: make(chan TextEvent, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx, h) }()

	// The DM is written first; if the guard is missing it would become the
	// first event and the test would see "private dm" instead of the chat.
	if err := writeFrame(peer, fromRadioPacket(decodedMeshPacket(from, mine, 0x11111111, "private dm"))); err != nil {
		t.Fatalf("write dm: %v", err)
	}
	if err := writeFrame(peer, fromRadioPacket(decodedMeshPacket(from, broadcastNodeNum, 0x22222222, "channel chat"))); err != nil {
		t.Fatalf("write broadcast: %v", err)
	}

	select {
	case ev := <-h.texts:
		if ev.Text != "channel chat" {
			t.Fatalf("first relayed text = %q, want only the broadcast", ev.Text)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("broadcast text was not relayed")
	}
}

func TestRunNamesDecodedFrameFromLocalChannels(t *testing.T) {
	const (
		from = uint32(0x3364d559)
		id   = uint32(0x0badf00d)
		text = "locally decoded"
	)
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()

	c := &Client{
		transport:    local,
		reader:       newFrameReader(local, nil),
		nodes:        make(map[uint32]*Node),
		channels:     make(map[int32]Channel),
		radioConfig:  make(map[string]any),
		moduleConfig: make(map[string]any),
	}
	c.channels[0] = Channel{Index: 0, Settings: &ChannelSettings{Name: "KGGALPHA"}}

	h := &recordingHandler{texts: make(chan TextEvent, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx, h) }()

	var mp []byte
	mp = protowire.AppendTag(mp, 1, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, from)
	mp = protowire.AppendTag(mp, 3, protowire.VarintType)
	mp = protowire.AppendVarint(mp, 0)
	mp = protowire.AppendTag(mp, 4, protowire.BytesType)
	mp = protowire.AppendBytes(mp, (&Data{Portnum: PortNumTextMessage, Payload: []byte(text)}).Marshal())
	mp = protowire.AppendTag(mp, 6, protowire.Fixed32Type)
	mp = protowire.AppendFixed32(mp, id)

	if err := writeFrame(peer, fromRadioPacket(mp)); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	select {
	case ev := <-h.texts:
		if ev.Text != text || ev.Channel != 0 || ev.ChannelName != "KGGALPHA" {
			t.Fatalf("event = %+v, want channel 0 named KGGALPHA", ev)
		}
		if ev.PacketID != id {
			t.Fatalf("packet id = %08x, want %08x", ev.PacketID, id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("decoded frame did not produce a text event")
	}
}
