package fttak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
