package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func serveBytes(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestReplaceSwapsOnMatchingChecksum(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "ft-cot-gateway")
	if err := os.WriteFile(exe, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := []byte("NEW-BINARY-BYTES")
	srv := serveBytes(t, newBin)
	defer srv.Close()

	if err := replace(context.Background(), srv.URL, sha256hex(newBin), exe); err != nil {
		t.Fatalf("replace: %v", err)
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "NEW-BINARY-BYTES" {
		t.Errorf("binary = %q, want the new bytes", got)
	}
	// No staging files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("dir has %d entries, want 1 (only the binary)", len(entries))
	}
}

func TestReplaceRefusesOnChecksumMismatch(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "ft-cot-gateway")
	_ = os.WriteFile(exe, []byte("OLD"), 0o755)
	srv := serveBytes(t, []byte("TAMPERED"))
	defer srv.Close()

	// Expected checksum is for different content → must refuse and keep OLD.
	err := replace(context.Background(), srv.URL, sha256hex([]byte("the-real-binary")), exe)
	if err == nil {
		t.Fatal("expected a checksum-mismatch error, got nil")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "OLD" {
		t.Errorf("binary = %q, want it untouched (OLD) on mismatch", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("dir has %d entries, want 1 (staging file must be cleaned up)", len(entries))
	}
}

func TestApplyRejectsNonGitHubURL(t *testing.T) {
	// A valid-length checksum but an attacker-chosen host must be refused before
	// anything is downloaded or the binary touched.
	sha := sha256hex([]byte("whatever"))
	for _, url := range []string{
		"http://attacker.example/evil",
		"https://attacker.example/ft-cot-gateway-linux-amd64",
		"https://github.com/someoneelse/repo/releases/download/v1/ft-cot-gateway-linux-amd64",
		"https://notgithub.com/mattronix/ft-cot-gateway/releases/x",
	} {
		if err := Apply(context.Background(), url, sha); err == nil {
			t.Errorf("Apply accepted untrusted URL %q, want rejection", url)
		}
	}
}

func TestReplaceRejectsMalformedChecksum(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "ft-cot-gateway")
	_ = os.WriteFile(exe, []byte("OLD"), 0o755)
	srv := serveBytes(t, []byte("whatever"))
	defer srv.Close()

	if err := replace(context.Background(), srv.URL, "not-a-sha", exe); err == nil {
		t.Fatal("expected rejection of a malformed checksum, got nil")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "OLD" {
		t.Errorf("binary = %q, want untouched", got)
	}
}
