package cot

import (
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

// TimeFormat is the ISO-8601 UTC layout FrostTak expects in CoT events.
const TimeFormat = "2006-01-02T15:04:05Z"

func fmtTime(t time.Time) string {
	return t.UTC().Format(TimeFormat)
}

// esc XML-escapes dynamic text for safe inclusion in attribute values and
// element content.
func esc(s string) string {
	return xmlReplacer.Replace(s)
}

var xmlReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
)

// PLI holds the inputs for a position CoT event.
type PLI struct {
	UID        string // e.g. "meshtastic-!a4c138b4"
	Type       string // e.g. "a-f-G-U-C"
	Lat        float64
	Lon        float64
	Hae        float64 // altitude in meters; use 9999999 if unknown
	HasHae     bool
	Callsign   string // full callsign incl. prefix, e.g. "MESH-Alice"
	GroupName  string
	GroupRole  string
	Version    string // gateway version string
	Battery    int
	HasBattery bool
	Remarks    string
	Now        time.Time
	Stale      time.Time
}

// BuildPLI renders a position/location CoT event.
func BuildPLI(p PLI) string {
	hae := "9999999"
	if p.HasHae {
		hae = fmt.Sprintf("%.1f", p.Hae)
	}
	battery := ""
	if p.HasBattery {
		battery = fmt.Sprintf(`<status battery="%d"/>`, p.Battery)
	}
	now := fmtTime(p.Now)
	var b strings.Builder
	fmt.Fprintf(&b, `<event version="2.0" uid="%s" type="%s" how="m-g" time="%s" start="%s" stale="%s">`,
		esc(p.UID), esc(p.Type), now, now, fmtTime(p.Stale))
	fmt.Fprintf(&b, `<point lat="%.7f" lon="%.7f" hae="%s" ce="9999999" le="9999999"/>`,
		p.Lat, p.Lon, hae)
	b.WriteString(`<detail>`)
	fmt.Fprintf(&b, `<contact callsign="%s"/>`, esc(p.Callsign))
	fmt.Fprintf(&b, `<__group name="%s" role="%s"/>`, esc(p.GroupName), esc(p.GroupRole))
	fmt.Fprintf(&b, `<takv device="Meshtastic" platform="meshtastic-gateway" os="LoRa" version="%s"/>`, esc(p.Version))
	b.WriteString(`<track course="0" speed="0"/>`)
	b.WriteString(battery)
	b.WriteString(`<precisionlocation geopointsrc="GPS" altsrc="GPS"/>`)
	fmt.Fprintf(&b, `<remarks>%s</remarks>`, esc(p.Remarks))
	b.WriteString(`</detail></event>`)
	return b.String()
}

// GeoChat holds the inputs for a chat CoT event.
type GeoChat struct {
	SenderUID      string // the node's PLI uid, e.g. "meshtastic-!a4c138b4"
	SenderCallsign string // full callsign incl. prefix
	Lat            float64
	Lon            float64
	HasPos         bool
	Text           string
	Now            time.Time
	Stale          time.Time // typically now + 24h
}

// BuildGeoChat renders an "All Chat Rooms" GeoChat CoT event.
func BuildGeoChat(g GeoChat) string {
	msgID := NewUUID()
	uid := fmt.Sprintf("GeoChat.%s.All Chat Rooms.%s", g.SenderUID, msgID)
	source := "BAO.F.ATAK." + g.SenderUID
	now := fmtTime(g.Now)
	lat, lon := g.Lat, g.Lon
	if !g.HasPos {
		lat, lon = 0, 0
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<event version="2.0" uid="%s" type="b-t-f" how="h-g-i-g-o" time="%s" start="%s" stale="%s">`,
		esc(uid), now, now, fmtTime(g.Stale))
	fmt.Fprintf(&b, `<point lat="%.7f" lon="%.7f" hae="0" ce="9999999" le="9999999"/>`, lat, lon)
	b.WriteString(`<detail>`)
	fmt.Fprintf(&b, `<__chat parent="RootContactGroup" groupOwner="false" messageId="%s" chatroom="All Chat Rooms" id="All Chat Rooms" senderCallsign="%s">`,
		esc(msgID), esc(g.SenderCallsign))
	fmt.Fprintf(&b, `<chatgrp uid0="%s" uid1="All Chat Rooms" id="All Chat Rooms"/>`, esc(g.SenderUID))
	b.WriteString(`</__chat>`)
	fmt.Fprintf(&b, `<link uid="%s" type="a-f-G-U-C" relation="p-p"/>`, esc(g.SenderUID))
	fmt.Fprintf(&b, `<remarks source="%s" to="All Chat Rooms" time="%s">%s</remarks>`,
		esc(source), now, esc(g.Text))
	b.WriteString(`</detail></event>`)
	return b.String()
}

// NewUUID returns a random RFC-4122 v4 UUID string.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
