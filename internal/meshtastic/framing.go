package meshtastic

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
)

// Stream framing for the Meshtastic serial/TCP protocol.
//
// Each frame on the wire is:
//
//	[0x94][0xC3][len_hi][len_lo][protobuf payload (len bytes)]
//
// where len is a big-endian uint16 (max 512). Anything on the wire that is not
// a well-formed frame (e.g. ASCII firmware debug log lines) is discarded by the
// reader's state machine.

const (
	start1   = 0x94
	start2   = 0xC3
	maxFrame = 512
)

// frameReader scans a byte stream for frames and returns decoded payloads.
type frameReader struct {
	r *bufio.Reader
	// logFn, if set, receives stray debug log lines (without framing).
	logFn func(string)
}

func newFrameReader(r io.Reader, logFn func(string)) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(r, 4096), logFn: logFn}
}

// readFrame returns the next protobuf payload, discarding stray bytes.
func (f *frameReader) readFrame() ([]byte, error) {
	var debug []byte
	for {
		b, err := f.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b != start1 {
			// Accumulate stray bytes as potential firmware debug output.
			if b == '\n' || b == '\r' {
				f.flushDebug(&debug)
			} else if b >= 0x20 && b < 0x7f {
				debug = append(debug, b)
				if len(debug) > 512 {
					f.flushDebug(&debug)
				}
			} else {
				debug = debug[:0]
			}
			continue
		}
		// Saw 0x94; peek the next byte.
		next, err := f.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if next != start2 {
			// Not a real frame start — stray 0x94. Put the byte back into the
			// debug accumulator logic by treating it as part of the scan.
			if next == start1 {
				// two 0x94 in a row: unread so we re-evaluate the second one
				if err := f.r.UnreadByte(); err != nil {
					return nil, err
				}
			}
			continue
		}
		// Read the 2-byte big-endian length.
		var lenBuf [2]byte
		if _, err := io.ReadFull(f.r, lenBuf[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 || n > maxFrame {
			// Bogus length — resync by continuing the scan.
			continue
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(f.r, payload); err != nil {
			return nil, err
		}
		return payload, nil
	}
}

func (f *frameReader) flushDebug(debug *[]byte) {
	if len(*debug) > 0 {
		if f.logFn != nil {
			f.logFn(string(*debug))
		}
		*debug = (*debug)[:0]
	}
}

// writeFrame wraps a protobuf payload in the stream framing and writes it.
func writeFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxFrame {
		return fmt.Errorf("frame too large: %d > %d", len(payload), maxFrame)
	}
	hdr := []byte{start1, start2, byte(len(payload) >> 8), byte(len(payload) & 0xff)}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return nil
}
