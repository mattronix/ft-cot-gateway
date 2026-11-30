package cot

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func fixedTime() time.Time {
	return time.Date(2026, 11, 30, 10, 20, 30, 0, time.UTC)
}

func TestBuildPLIWellFormed(t *testing.T) {
	out := BuildPLI(PLI{
		UID:        "meshtastic-!a4c138b4",
		Type:       "a-f-G-U-C",
		Lat:        51.1234567,
		Lon:        4.1234567,
		Hae:        12,
		HasHae:     true,
		Callsign:   "MESH-Alice & Bob",
		GroupName:  "Cyan",
		GroupRole:  "Team Member",
		Version:    "1.0.0",
		Battery:    87,
		HasBattery: true,
		Remarks:    "via mesh; SNR 5.5 RSSI -90 hops 2",
		Now:        fixedTime(),
		Stale:      fixedTime().Add(300 * time.Second),
	})
	if err := xml.Unmarshal([]byte(out), new(interface{})); err != nil {
		t.Fatalf("PLI not well-formed XML: %v\n%s", err, out)
	}
	for _, want := range []string{
		`uid="meshtastic-!a4c138b4"`,
		`type="a-f-G-U-C"`,
		`how="m-g"`,
		`time="2026-11-30T10:20:30Z"`,
		`stale="2026-11-30T10:25:30Z"`,
		`callsign="MESH-Alice &amp; Bob"`,
		`<status battery="87"/>`,
		`hae="12.0"`,
		`ce="9999999" le="9999999"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("PLI missing %q\ngot: %s", want, out)
		}
	}
}

func TestBuildPLIUnknownAltitude(t *testing.T) {
	out := BuildPLI(PLI{UID: "x", Type: "a-f-G-U-C", Now: fixedTime(), Stale: fixedTime()})
	if !strings.Contains(out, `hae="9999999"`) {
		t.Errorf("expected hae=9999999 when altitude unknown, got: %s", out)
	}
	if strings.Contains(out, "<status battery") {
		t.Errorf("did not expect battery element when HasBattery=false")
	}
}

func TestBuildGeoChatWellFormed(t *testing.T) {
	out := BuildGeoChat(GeoChat{
		SenderUID:      "meshtastic-!a4c138b4",
		SenderCallsign: "MESH-Alice",
		Lat:            51.1,
		Lon:            4.1,
		HasPos:         true,
		Text:           "hello <there>",
		Now:            fixedTime(),
		Stale:          fixedTime().Add(24 * time.Hour),
	})
	if err := xml.Unmarshal([]byte(out), new(interface{})); err != nil {
		t.Fatalf("GeoChat not well-formed XML: %v\n%s", err, out)
	}
	for _, want := range []string{
		`type="b-t-f"`,
		`how="h-g-i-g-o"`,
		`source="BAO.F.ATAK.meshtastic-!a4c138b4"`,
		`uid="GeoChat.meshtastic-!a4c138b4.All Chat Rooms.`,
		`hello &lt;there&gt;`,
		`<chatgrp uid0="meshtastic-!a4c138b4"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("GeoChat missing %q\ngot: %s", want, out)
		}
	}
}

func TestBuildGeoChatGatewayID(t *testing.T) {
	out := BuildGeoChat(GeoChat{
		SenderUID:      "meshtastic-!a4c138b4",
		SenderCallsign: "MESH-Alice",
		Text:           "hi",
		Now:            fixedTime(),
		Stale:          fixedTime().Add(24 * time.Hour),
		GatewayID:      "gw_8f3a2",
	})
	if !strings.Contains(out, `<fttak_gateway id="gw_8f3a2"/>`) {
		t.Errorf("expected fttak_gateway marker, got: %s", out)
	}

	noID := BuildGeoChat(GeoChat{SenderUID: "x", Text: "hi", Now: fixedTime(), Stale: fixedTime()})
	if strings.Contains(noID, "fttak_gateway") {
		t.Errorf("did not expect fttak_gateway marker when GatewayID is empty, got: %s", noID)
	}
}

func TestNewUUIDFormat(t *testing.T) {
	u := NewUUID()
	if len(u) != 36 || strings.Count(u, "-") != 4 {
		t.Errorf("unexpected uuid format: %q", u)
	}
	if u[14] != '4' {
		t.Errorf("expected version-4 uuid, got %q", u)
	}
}
