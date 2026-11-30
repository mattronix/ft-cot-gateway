package logbuf

import "testing"

func TestTakeReturnsAndClears(t *testing.T) {
	b := New(1024)
	if b.Take() != nil {
		t.Fatal("empty buffer should Take() nil")
	}
	_, _ = b.Write([]byte("hello "))
	_, _ = b.Write([]byte("world"))
	if got := string(b.Take()); got != "hello world" {
		t.Fatalf("Take() = %q, want %q", got, "hello world")
	}
	if b.Take() != nil {
		t.Fatal("Take() should be nil after draining")
	}
}

func TestCapKeepsNewestBytes(t *testing.T) {
	b := New(10)
	_, _ = b.Write([]byte("0123456789abcde")) // 15 bytes into a 10-byte cap
	if got := string(b.Take()); got != "56789abcde" {
		t.Fatalf("Take() = %q, want newest 10 %q", got, "56789abcde")
	}
}

func TestWriteReportsFullLength(t *testing.T) {
	b := New(4) // smaller than the write, but Write must still report the full len
	n, err := b.Write([]byte("abcdef"))
	if err != nil || n != 6 {
		t.Fatalf("Write() = (%d, %v), want (6, nil)", n, err)
	}
}
