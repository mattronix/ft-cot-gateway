package meshtastic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

// encryptForTest is the firmware's CryptoEngine::encrypt: AES-CTR with
// nonce = packet id (LE, 8 bytes) || from node (LE, 4 bytes) || zero pad.
func encryptForTest(t *testing.T, key []byte, packetID, from uint32, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	var nonce [16]byte
	binary.LittleEndian.PutUint32(nonce[0:4], packetID)
	binary.LittleEndian.PutUint32(nonce[8:12], from)
	out := make([]byte, len(plain))
	cipher.NewCTR(block, nonce[:]).XORKeyStream(out, plain)
	return out
}

func TestExpandPSKMatchesFirmware(t *testing.T) {
	short := bytes.Repeat([]byte{0x11}, 20)
	shortExpanded := make([]byte, 32)
	copy(shortExpanded, short)

	cases := []struct {
		name    string
		psk     []byte
		role    int32
		primary []byte
		want    []byte
	}{
		{"empty primary means cleartext", nil, ChannelRolePrimary, nil, nil},
		{"index 0 disables encryption", []byte{0}, ChannelRolePrimary, nil, nil},
		{"index 1 is the public default key", []byte{1}, ChannelRolePrimary, nil, defaultPSK[:]},
		{"index 2 bumps the last default-key byte", []byte{2}, ChannelRolePrimary, nil,
			append(append([]byte(nil), defaultPSK[:len(defaultPSK)-1]...), defaultPSK[len(defaultPSK)-1]+1)},
		{"AES128 passes through", bytes.Repeat([]byte{0x22}, 16), ChannelRolePrimary, nil, bytes.Repeat([]byte{0x22}, 16)},
		{"short AES256 zero-pads to 32", short, ChannelRolePrimary, nil, shortExpanded},
		{"AES256 passes through", bytes.Repeat([]byte{0x33}, 32), ChannelRolePrimary, nil, bytes.Repeat([]byte{0x33}, 32)},
		{"secondary with no PSK inherits primary", nil, ChannelRoleSecondary, bytes.Repeat([]byte{0x44}, 16), bytes.Repeat([]byte{0x44}, 16)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := expandPSK(tc.psk, tc.role, tc.primary)
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("expandPSK(%x, %d) = %x, want %x", tc.psk, tc.role, got, tc.want)
			}
		})
	}
}

func TestChannelHashXorsNameAndKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	if got, want := channelHash("KGGALPHA", key), uint8(0x1f); got != want {
		t.Fatalf("channelHash(KGGALPHA, 32*0x42) = 0x%02x, want 0x%02x", got, want)
	}
}

func TestDecryptPacketWithServerKey(t *testing.T) {
	const (
		name = "KGGALPHA"
		from = uint32(0x3364d558)
		id   = uint32(0x12345678)
		text = "hello from another mesh"
	)
	key := bytes.Repeat([]byte{0x42}, 32)
	plain := (&Data{Portnum: PortNumTextMessage, Payload: []byte(text)}).Marshal()

	c := &Client{channels: make(map[int32]Channel)}
	// The local radio only has its own channel/key; the server key is what
	// opens the foreign frame.
	c.storeChannel(&Channel{
		Index: 0, Role: ChannelRolePrimary,
		Settings: &ChannelSettings{Name: "LOCAL", PSK: bytes.Repeat([]byte{0x11}, 32)},
	})
	c.SetServerChannels([]ServerChannel{{Name: name, PSK: key}})

	mp := &MeshPacket{
		From:      from,
		ID:        id,
		Channel:   uint32(channelHash(name, key)),
		Encrypted: encryptForTest(t, key, id, from, plain),
	}
	got, d, ok := c.decryptPacket(mp)
	if !ok {
		t.Fatal("decryptPacket failed with the matching server key")
	}
	if got.name != name || got.index != -1 || got.source != "server" {
		t.Fatalf("key = %+v, want name=%q index=-1 source=server", got, name)
	}
	if d.Portnum != PortNumTextMessage || string(d.Payload) != text {
		t.Fatalf("decoded = %+v, want text %q", d, text)
	}
}

func TestDecryptPacketStillFindsKeyWhenChannelHashDiffers(t *testing.T) {
	const (
		from = uint32(0x3364d558)
		id   = uint32(0xaabbccdd)
		text = "same PSK, different channel name"
	)
	key := bytes.Repeat([]byte{0x55}, 16)
	plain := (&Data{Portnum: PortNumTextMessage, Payload: []byte(text)}).Marshal()

	c := &Client{channels: make(map[int32]Channel)}
	c.SetServerChannels([]ServerChannel{{Name: "TL-KGGALPHA", PSK: key}})

	mp := &MeshPacket{
		From:      from,
		ID:        id,
		Channel:   uint32(channelHash("a-different-name", key)), // sender's channel name
		Encrypted: encryptForTest(t, key, id, from, plain),
	}
	_, d, ok := c.decryptPacket(mp)
	if !ok || string(d.Payload) != text {
		t.Fatalf("decryptPacket = (%v, %v), want the text payload", d, ok)
	}
}

func TestDecryptPacketRejectsWrongKey(t *testing.T) {
	const (
		from = uint32(0x3364d558)
		id   = uint32(0x01020304)
	)
	right := bytes.Repeat([]byte{0x66}, 32)
	wrong := bytes.Repeat([]byte{0x77}, 32)
	plain := (&Data{Portnum: PortNumTextMessage, Payload: []byte("secret")}).Marshal()

	c := &Client{channels: make(map[int32]Channel)}
	c.SetServerChannels([]ServerChannel{{Name: "OTHER", PSK: wrong}})

	mp := &MeshPacket{
		From:      from,
		ID:        id,
		Channel:   uint32(channelHash("OTHER", wrong)),
		Encrypted: encryptForTest(t, right, id, from, plain),
	}
	if _, d, ok := c.decryptPacket(mp); ok {
		t.Fatalf("decryptPacket accepted a wrong key and produced %+v", d)
	}
}
