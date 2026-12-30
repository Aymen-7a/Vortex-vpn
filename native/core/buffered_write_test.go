//go:build linux && !android

package main

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

// Simulate a protocol header followed by the first application write. The
// fixed-size Buffer is allowed to reject an overrun, but BufferedWriter must
// split the write and pass real transport failures back to the caller.
func TestBufferedHandshakeWrite(t *testing.T) {
	// Match the header size of the loopback Trojan request to echo.test.
	header := bytes.Repeat([]byte{0x41}, 74)
	room := buf.Size - len(header)
	for _, size := range []int{room - 1, room, room + 1, buf.Size, 4*buf.Size + 3} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			var sink bytes.Buffer
			w := buf.NewBufferedWriter(buf.NewWriter(&sink))
			body := make([]byte, size)
			for i := range body {
				body[i] = byte(i % 251)
			}
			for _, data := range [][]byte{header, body} {
				if n, err := w.Write(data); err != nil || n != len(data) {
					t.Fatalf("wrote %d of %d bytes: %v", n, len(data), err)
				}
			}
			if err := w.SetBuffered(false); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sink.Bytes(), bytes.Join([][]byte{header, body}, nil)) {
				t.Fatal("lost, reordered or duplicated bytes")
			}
		})
	}
	t.Run("flush failure", func(t *testing.T) {
		r, pipe := io.Pipe()
		r.Close()
		defer pipe.Close()
		w := buf.NewBufferedWriter(buf.NewWriter(pipe))
		if _, err := w.Write(header); err != nil {
			t.Fatal(err)
		}
		n, err := w.Write(make([]byte, buf.Size))
		if !errors.Is(err, io.ErrClosedPipe) || n != room {
			t.Fatalf("expected the first failed flush at %d bytes, got %d: %v", room, n, err)
		}
	})
}
