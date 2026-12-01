package meshtastic

// Meshtastic channel encryption. The radio normally decrypts every channel it
// has been configured with, but it forwards frames it could NOT open to the
// phone/API with the ciphertext in MeshPacket.encrypted and the channel HASH in
// MeshPacket.channel. That is exactly the traffic a gateway hears from another
// network's mesh: we hold the PSKs server-side (learned from every gateway's
// handshake channel list), so we can decrypt those frames ourselves.
//
// The wire format is AES-CTR with the channel key expanded exactly like the
// firmware's Channels::getKey(), and a 16-byte nonce built from the packet id
// and sending node number (see CryptoEngine::initNonce). The channel hash is
// the XOR of the channel name bytes and the expanded key bytes.

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"log"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// defaultPSK is the firmware's public default channel key (Channels.h). A
// one-byte PSK value is an index into this key, with the final byte bumped by
// index-1 — the same expansion the radio applies.
var defaultPSK = [16]byte{
	0xd4, 0xf1, 0xbb, 0x3a, 0x20, 0x29, 0x07, 0x59,
	0xf0, 0xbc, 0xff, 0xab, 0xcf, 0x4e, 0x69, 0x01,
}

// ServerChannel is one channel PSK downloaded from FrostTak. PSK is the raw
// bytes as stored by the server (urlsafe-base64 decoded by the caller).
type ServerChannel struct {
	Name string
	PSK  []byte
}

// channelKey is one usable AES key plus the identity needed to explain where a
// decrypted frame came from. index is the local radio channel index when this
// radio has the channel configured, or -1 for a server-only key.
type channelKey struct {
	name   string
	key    []byte
	hash   uint8
	index  int32
	source string // "radio" | "server"
}

// SetOnUnknownKey installs a callback fired when an encrypted frame does not
// match any key we currently hold, so the gateway can fetch a fresh server key
// list. The callback must be fast and non-blocking; it runs on the read loop.
func (c *Client) SetOnUnknownKey(fn func()) {
	if fn != nil {
		c.unknownKey.Store(fn)
	}
}

func (c *Client) notifyUnknownKey() {
	if fn, ok := c.unknownKey.Load().(func()); ok && fn != nil {
		fn()
	}
}

// KeyCount reports how many distinct radio+server channel keys are loaded.
func (c *Client) KeyCount() int {
	c.keyMu.RLock()
	defer c.keyMu.RUnlock()
	return len(c.keys)
}

// SetServerChannels replaces the extra server-held keyring. Radio channels are
// always tried too and take precedence in the combined ring; duplicates are
// dropped by (name, key). Safe to call before or after the handshake and while
// the read loop is running.
func (c *Client) SetServerChannels(chs []ServerChannel) {
	server := make([]channelKey, 0, len(chs))
	seen := make(map[string]struct{}, len(chs))
	for _, sc := range chs {
		name := strings.TrimSpace(sc.Name)
		key := expandPSK(sc.PSK, ChannelRolePrimary, nil)
		if len(key) == 0 {
			continue
		}
		id := name + "\x00" + string(key)
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		server = append(server, channelKey{
			name:   name,
			key:    key,
			hash:   channelHash(name, key),
			index:  -1,
			source: "server",
		})
	}

	c.keyMu.Lock()
	prev := keyFingerprint(c.serverKeys)
	c.serverKeys = server
	c.rebuildCombinedLocked()
	next := keyFingerprint(c.serverKeys)
	total := len(c.keys)
	c.keyMu.Unlock()

	if prev != next {
		// Names only — never log key material. Repeats are filtered so the
		// periodic refresh does not spam the gateway log.
		names := make([]string, 0, len(server))
		for _, k := range server {
			names = append(names, k.name)
		}
		log.Printf("meshtastic: server keyring updated: %d extra channel key(s), %d total (%s)",
			len(server), total, strings.Join(names, ", "))
	}
}

// rebuildRadioKeys derives the keyring from the node's handshake channel list.
// Must be called after channels change (handshake or a live config update).
func (c *Client) rebuildRadioKeys() {
	c.mu.RLock()
	chans := make([]Channel, 0, len(c.channels))
	for _, ch := range c.channels {
		chans = append(chans, ch)
	}
	c.mu.RUnlock()
	sort.Slice(chans, func(i, j int) bool { return chans[i].Index < chans[j].Index })

	// A secondary channel with an empty PSK inherits the primary channel's
	// key (firmware Channels::getKey). Resolve that once up front.
	var primary []byte
	for _, ch := range chans {
		if ch.Role == ChannelRolePrimary && ch.Settings != nil {
			primary = expandPSK(ch.Settings.PSK, ch.Role, nil)
			break
		}
	}

	keys := make([]channelKey, 0, len(chans))
	for _, ch := range chans {
		if ch.Role == ChannelRoleDisabled || ch.Settings == nil {
			continue
		}
		key := expandPSK(ch.Settings.PSK, ch.Role, primary)
		if len(key) == 0 {
			continue
		}
		name := ch.Settings.Name
		keys = append(keys, channelKey{
			name:   name,
			key:    key,
			hash:   channelHash(name, key),
			index:  ch.Index,
			source: "radio",
		})
	}

	c.keyMu.Lock()
	c.radioKeys = keys
	c.rebuildCombinedLocked()
	c.keyMu.Unlock()
}

// rebuildCombinedLocked rebuilds the deduplicated union. Server-only keys get
// their local index resolved by channel name, so a frame we decrypt with a
// server key can still be routed to the radio channel that carries that
// network. Caller must hold keyMu.
func (c *Client) rebuildCombinedLocked() {
	combined := make([]channelKey, 0, len(c.radioKeys)+len(c.serverKeys))
	seen := make(map[string]struct{}, cap(combined))
	add := func(k channelKey) {
		id := k.name + "\x00" + string(k.key)
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		combined = append(combined, k)
	}
	for _, k := range c.radioKeys {
		add(k)
	}
	for _, k := range c.serverKeys {
		k.index = -1
		for _, rk := range c.radioKeys {
			if strings.EqualFold(rk.name, k.name) {
				k.index = rk.index
				break
			}
		}
		add(k)
	}
	c.keys = combined
}

func keyFingerprint(keys []channelKey) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.name)
		b.WriteByte(0)
		b.Write(k.key)
		b.WriteByte(0)
	}
	return b.String()
}

// expandPSK mirrors firmware Channels::getKey: no key means cleartext (except
// that an empty secondary inherits the primary key), a one-byte value indexes
// the default PSK, and short AES128/AES256 keys are zero-padded.
func expandPSK(psk []byte, role int32, primary []byte) []byte {
	switch {
	case len(psk) == 0:
		if role == ChannelRoleSecondary && len(primary) > 0 {
			return append([]byte(nil), primary...)
		}
		return nil
	case len(psk) == 1:
		if psk[0] == 0 {
			return nil // encryption explicitly disabled
		}
		key := append([]byte(nil), defaultPSK[:]...)
		key[len(key)-1] += psk[0] - 1
		return key
	case len(psk) == 16:
		return append([]byte(nil), psk...)
	case len(psk) < 16:
		key := make([]byte, 16)
		copy(key, psk)
		return key
	case len(psk) < 32:
		key := make([]byte, 32)
		copy(key, psk)
		return key
	case len(psk) == 32:
		return append([]byte(nil), psk...)
	default:
		return nil // malformed / unsupported key length
	}
}

func xorHash(b []byte) uint8 {
	var h uint8
	for _, c := range b {
		h ^= c
	}
	return h
}

// channelHash is Channels::generateHash: XOR(channel name) ^ XOR(expanded key).
func channelHash(name string, key []byte) uint8 {
	return xorHash([]byte(name)) ^ xorHash(key)
}

// decryptPacket tries the current keyring against an encrypted MeshPacket. Keys
// whose precomputed channel hash matches the frame's on-air hash are tried
// first; then every remaining key (a sender may use a different channel NAME
// with the same PSK, which changes the hash but not the ciphertext).
func (c *Client) decryptPacket(mp *MeshPacket) (channelKey, *Data, bool) {
	c.keyMu.RLock()
	keys := append([]channelKey(nil), c.keys...)
	c.keyMu.RUnlock()

	want := uint8(mp.Channel)
	attempted := make(map[string]struct{}, len(keys))
	for _, hashMatch := range []bool{true, false} {
		for _, k := range keys {
			if (k.hash == want) != hashMatch {
				continue
			}
			id := string(k.key)
			if _, ok := attempted[id]; ok {
				continue
			}
			attempted[id] = struct{}{}
			if d, ok := decryptData(k.key, mp); ok {
				return k, d, true
			}
		}
	}
	return channelKey{}, nil, false
}

func decryptData(key []byte, mp *MeshPacket) (*Data, bool) {
	if len(key) != 16 && len(key) != 32 {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}

	var nonce [16]byte
	binary.LittleEndian.PutUint32(nonce[0:4], mp.ID)
	binary.LittleEndian.PutUint32(nonce[8:12], mp.From)
	if d, ok := decryptWithNonce(block, nonce[:], mp.Encrypted); ok {
		return d, true
	}

	// Pre-2.2 firmware built the nonce from the packet id alone; modern
	// firmware (2.2+) also mixes in the sending node number. Try both so a
	// gateway can still hear old nodes on a channel the radio itself missed.
	binary.LittleEndian.PutUint32(nonce[8:12], 0)
	return decryptWithNonce(block, nonce[:], mp.Encrypted)
}

func decryptWithNonce(block cipher.Block, nonce, ciphertext []byte) (*Data, bool) {
	plain := make([]byte, len(ciphertext))
	cipher.NewCTR(block, nonce).XORKeyStream(plain, ciphertext)
	d, err := unmarshalData(plain)
	if err != nil || !plausibleData(d) {
		return nil, false
	}
	return d, true
}

// plausibleData is the decrypt-or-not gate: a wrong key almost always fails
// the protobuf wire format, and rejecting implausible field contents keeps the
// remaining false-positive probability negligible.
func plausibleData(d *Data) bool {
	switch d.Portnum {
	case PortNumTextMessage:
		if len(d.Payload) == 0 || !utf8.Valid(d.Payload) {
			return false
		}
		printable, total := 0, 0
		for _, r := range string(d.Payload) {
			total++
			if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
				printable++
			}
		}
		return total > 0 && printable*10 >= total*9
	case PortNumPosition:
		p, err := unmarshalPosition(d.Payload)
		if err != nil || (!p.HasLat && !p.HasLon) {
			return false
		}
		if p.HasLat && (p.LatitudeI < -900000000 || p.LatitudeI > 900000000) {
			return false
		}
		if p.HasLon && (p.LongitudeI < -1800000000 || p.LongitudeI > 1800000000) {
			return false
		}
		return true
	case PortNumNodeInfo:
		u, err := unmarshalUser(d.Payload)
		return err == nil && (u.ID != "" || u.LongName != "" || len(u.PublicKey) > 0)
	case PortNumRouting:
		_, ok := RoutingError(d.Payload)
		return ok
	case PortNumTelemetry:
		_, err := UnmarshalTelemetry(d.Payload)
		return err == nil && len(d.Payload) > 0
	default:
		return false
	}
}

// channelName resolves a local channel index to the name the node reported.
func (c *Client) channelName(index int32) string {
	if index < 0 {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	ch, ok := c.channels[index]
	if !ok || ch.Settings == nil {
		return ""
	}
	return ch.Settings.Name
}
