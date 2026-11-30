// Package logbuf is a capped, concurrency-safe sink for the daemon's log output.
// The standard logger tees into it (alongside stderr/journald) so the runtime
// can stream recent lines to the FrostTak server for the admin "gateway logs"
// viewer. Capped by bytes (newest kept) so an unreachable server can't grow it
// without bound.
package logbuf

import "sync"

// Buffer accumulates log bytes for periodic draining. Safe for concurrent
// writes from the logger and draining from the push loop.
type Buffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

// New returns a buffer that retains at most max bytes (the newest). A
// non-positive max defaults to 256 KiB.
func New(max int) *Buffer {
	if max <= 0 {
		max = 256 * 1024
	}
	return &Buffer{max: max}
}

// Write appends log output. It implements io.Writer and always reports a full,
// successful write — the logger must never see a short write or error.
func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		// Keep the newest max bytes; copy so the backing array can be freed.
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	b.mu.Unlock()
	return len(p), nil
}

// Take returns all buffered bytes and clears the buffer, or nil when empty.
func (b *Buffer) Take() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) == 0 {
		return nil
	}
	out := b.buf
	b.buf = nil
	return out
}
