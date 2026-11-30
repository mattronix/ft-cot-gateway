// Package selfupdate replaces the running ft-cot-gateway binary in place with a
// server-chosen release, verified against a SHA256 the server supplies. On
// success the caller should exit so the service manager (systemd Restart=always)
// relaunches into the new binary.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// maxBinary caps the download so a bad URL can't exhaust the disk. A static Go
// binary for this daemon is well under this.
const maxBinary = 200 << 20 // 200 MiB

// updateURLPrefix pins self-update downloads to THIS project's GitHub releases.
// The server supplies the URL, but a compromised or on-path server can then only
// ever point us at a genuine ft-cot-gateway release asset (never an arbitrary
// host or repo), so combined with the SHA256 check the worst case is an
// unexpected version, not arbitrary root code execution.
const updateURLPrefix = "https://github.com/mattronix/ft-cot-gateway/releases/"

// allowedUpdateHost reports whether h is a GitHub release-download host we
// trust to follow a redirect to (releases 302 to objects.githubusercontent.com).
func allowedUpdateHost(h string) bool {
	h = strings.ToLower(h)
	return h == "github.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

// Apply downloads url, verifies its SHA256 against sha256Hex, and atomically
// replaces the currently-running executable. The binary is NEVER swapped unless
// the checksum matches exactly. Requires write access to the binary's directory
// (ensured by the systemd unit's ownership / ReadWritePaths), returning a clear
// error otherwise.
func Apply(ctx context.Context, url, sha256Hex string) error {
	// Pin the source: a trusted-by-SHA256-only model still must not fetch the
	// bytes-to-exec from an attacker-chosen host/repo.
	if !strings.HasPrefix(url, updateURLPrefix) {
		return fmt.Errorf("refusing update: %q is not an ft-cot-gateway GitHub release URL", url)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate self: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return replace(ctx, url, sha256Hex, exe)
}

// replace is Apply's testable core: it targets an explicit path instead of the
// running executable.
func replace(ctx context.Context, url, sha256Hex, exe string) error {
	want := strings.ToLower(strings.TrimSpace(sha256Hex))
	if len(want) != 64 {
		return fmt.Errorf("refusing update: expected a 64-hex SHA256, got %q", sha256Hex)
	}
	dir := filepath.Dir(exe)

	// Reclaim any staging files stranded by a prior hard kill (SIGKILL / power
	// loss bypasses the defer below), so they can't accumulate in the bin dir.
	if matches, _ := filepath.Glob(filepath.Join(dir, ".ft-cot-gateway.new-*")); matches != nil {
		for _, m := range matches {
			os.Remove(m)
		}
	}

	// Stage the download in the same directory so the final rename is atomic
	// (same filesystem). Removed on any failure; renamed away on success.
	tmp, err := os.CreateTemp(dir, ".ft-cot-gateway.new-*")
	if err != nil {
		return fmt.Errorf("create staging file (need write access to %s): %w", dir, err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		tmp.Close()
		if !committed {
			os.Remove(tmpName)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// Keep every redirect hop on HTTPS and inside the GitHub release CDN, so the
	// pinned prefix can't be laundered through an off-host redirect.
	client := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || !allowedUpdateHost(r.URL.Hostname()) {
				return fmt.Errorf("refusing redirect to %s://%s", r.URL.Scheme, r.URL.Host)
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBinary)); err != nil {
		return fmt.Errorf("write staging file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("flush staging file: %w", err)
	}

	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("checksum mismatch: downloaded %s, expected %s", got, want)
	}

	if err := os.Chmod(tmpName, 0o755); err != nil {
		return fmt.Errorf("chmod staging file: %w", err)
	}

	// Renaming over a running ELF is allowed on Linux: the running process
	// keeps its open inode and the next start execs the new file.
	if err := os.Rename(tmpName, exe); err != nil {
		return fmt.Errorf("replace %s: %w", exe, err)
	}
	committed = true
	return nil
}
