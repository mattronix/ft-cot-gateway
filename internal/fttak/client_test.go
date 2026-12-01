package fttak

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A front proxy that 301-redirects http→https (or to any different origin) must
// not break registration: Go's default client would downgrade the POST to GET
// and drop the body, so the POST-only /register answers 405. The client should
// instead adopt the redirect target as its base and retry the same request.
func TestRegisterSelfHealsRedirectPreservingPost(t *testing.T) {
	var gotMethod, gotBody, gotKey string
	hit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		gotMethod = r.Method
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		gotKey = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, upstream.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer front.Close()

	c := New(front.URL, "ftk_test", "v0.1.0")
	if err := c.Register(context.Background(), "v9.9.9", "test-host"); err != nil {
		t.Fatalf("Register across redirect: %v", err)
	}
	if !hit {
		t.Fatal("upstream was never reached")
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST (redirect must not downgrade to GET)", gotMethod)
	}
	if !strings.Contains(gotBody, `"version":"v9.9.9"`) {
		t.Errorf("body = %q, want the JSON register payload (body must survive redirect)", gotBody)
	}
	if gotKey != "ftk_test" {
		t.Errorf("X-API-Key = %q, want ftk_test", gotKey)
	}
	if got, want := c.base(), strings.TrimRight(upstream.URL, "/"); got != want {
		t.Errorf("base = %q, want %q (base should be upgraded after redirect)", got, want)
	}
}

// GetConfig must parse the {config, update} envelope and keep working across a
// redirect. It also carries our arch/version headers so the server can decide
// whether to hand back an update.
func TestGetConfigEnvelopeAndRedirect(t *testing.T) {
	var gotArch, gotVersion string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotArch = r.Header.Get("X-Gateway-Arch")
		gotVersion = r.Header.Get("X-Gateway-Version")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"config":{"connection":"tcp","tcpHost":"1.2.3.4","tcpPort":4403},`+
			`"update":{"version":"v0.2.0","url":"https://example/bin","sha256":"abc"}}`)
	}))
	defer upstream.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, upstream.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer front.Close()

	c := New(front.URL, "ftk_test", "v0.1.0")
	poll, err := c.GetConfig(context.Background())
	if err != nil {
		t.Fatalf("GetConfig across redirect: %v", err)
	}
	if !poll.Found {
		t.Fatal("found = false, want true")
	}
	if poll.Config.Connection != "tcp" || poll.Config.TCPHost != "1.2.3.4" {
		t.Errorf("cfg = %+v, want connection=tcp host=1.2.3.4", poll.Config)
	}
	if poll.Update == nil || poll.Update.Version != "v0.2.0" {
		t.Fatalf("update = %+v, want version v0.2.0", poll.Update)
	}
	if gotVersion != "v0.1.0" {
		t.Errorf("X-Gateway-Version = %q, want v0.1.0", gotVersion)
	}
	if gotArch == "" {
		t.Errorf("X-Gateway-Arch was not sent")
	}
}

// A bare config object (older server, no envelope) is still accepted.
func TestGetConfigAcceptsBareConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"connection":"usb","callsignPrefix":"X-"}`)
	}))
	defer srv.Close()
	c := New(srv.URL, "ftk_test", "v0.1.0")
	poll, err := c.GetConfig(context.Background())
	if err != nil || !poll.Found {
		t.Fatalf("GetConfig bare: found=%v err=%v", poll.Found, err)
	}
	if poll.Config.Connection != "usb" || poll.Config.CallsignPrefix != "X-" {
		t.Errorf("cfg = %+v, want connection=usb prefix=X-", poll.Config)
	}
	if poll.Update != nil {
		t.Errorf("update = %+v, want nil for a bare config", poll.Update)
	}
}

// The server hands its channel PSKs to authenticated gateways so the daemon
// can open frames its own radio could not decode.
func TestMeshKeysFetchesChannelKeyring(t *testing.T) {
	var gotPath, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("X-API-Key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"channels":[{"name":"KGGALPHA","psk":"To7wq8Clo3mLL8iLSam9JagAoc0iihk4-pYSvvs5ffI="}]}`)
	}))
	defer srv.Close()

	keys, err := New(srv.URL, "ftk_test", "test").MeshKeys(context.Background())
	if err != nil {
		t.Fatalf("MeshKeys: %v", err)
	}
	if gotPath != "/api/gateways/mesh-keys" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotKey != "ftk_test" {
		t.Fatalf("api key = %q", gotKey)
	}
	if len(keys) != 1 || keys[0].Name != "KGGALPHA" ||
		keys[0].Psk != "To7wq8Clo3mLL8iLSam9JagAoc0iihk4-pYSvvs5ffI=" {
		t.Fatalf("keys = %+v", keys)
	}
}

// A 404 (older server without the keyring route) must degrade to "no extra
// keys", not a permanent error loop.
func TestMeshKeys404IsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	keys, err := New(srv.URL, "ftk_test", "test").MeshKeys(context.Background())
	if err != nil || keys != nil {
		t.Fatalf("MeshKeys = (%v, %v), want (nil, nil)", keys, err)
	}
}

// The server claims inbound reports by packet id, so transient 5xx failures are
// safe (and important) to retry: a brief server restart must not drop mesh chat.
func TestReportInboundRetriesTransientFailures(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "temporarily unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"outcome": "bridged"})
	}))
	defer srv.Close()

	c := New(srv.URL, "ftk_test", "test")
	outcome, err := c.ReportInbound(context.Background(), InboundReport{
		Index: 0, Text: "hello", NodeId: "!a4c138b4", PacketId: "42",
	})
	if err != nil {
		t.Fatalf("ReportInbound: %v", err)
	}
	if outcome != "bridged" {
		t.Fatalf("outcome = %q, want bridged", outcome)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

// A permanent rejection (bad API key, malformed body) must fail fast instead of
// hammering the server three times.
func TestReportInboundDoesNotRetryPermanentFailures(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := New(srv.URL, "ftk_test", "test")
	if _, err := c.ReportInbound(context.Background(), InboundReport{Index: 0, Text: "hi"}); err == nil {
		t.Fatal("ReportInbound succeeded, want an error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on 401)", got)
	}
}
