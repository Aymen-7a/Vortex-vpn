package splithttp

import (
	"bytes"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

type consumingSink struct {
	received  bytes.Buffer
	failAfter int
	closed    bool
}

func (s *consumingSink) WriteMultiBuffer(mb buf.MultiBuffer) error {
	// Deterministically model an upload that finishes before Write returns.
	defer buf.ReleaseMulti(mb)
	if s.failAfter > 0 && s.received.Len() >= s.failAfter {
		return io.ErrClosedPipe
	}
	for _, chunk := range mb {
		s.received.Write(chunk.Bytes())
	}
	return nil
}

func (s *consumingSink) Close() error {
	s.closed = true
	return nil
}

func TestPayloadWriterCountsConsumedBuffers(t *testing.T) {
	sink := &consumingSink{}
	w := payloadUploadWriter{sink}
	var expected bytes.Buffer
	for _, size := range []int{0, 257, 428, buf.Size, 32771} {
		message := make([]byte, size)
		for i := range message {
			message[i] = byte(i % 251)
		}
		expected.Write(message)
		n, err := w.Write(message)
		if err != nil || n != size || !bytes.Equal(expected.Bytes(), sink.received.Bytes()) {
			t.Fatalf("write %d returned %d and %v, received %d bytes", size, n, err, sink.received.Len())
		}
	}
	if err := w.Close(); err != nil || !sink.closed {
		t.Fatal("pipe was not closed")
	}
}

func TestPayloadWriterReportsOnlyCompletedChunks(t *testing.T) {
	sink := &consumingSink{failAfter: buf.Size}
	n, err := (payloadUploadWriter{sink}).Write(make([]byte, buf.Size+1))
	if err != io.ErrClosedPipe || n != buf.Size || sink.received.Len() != n {
		t.Fatalf("accepted %d bytes, reported %d and %v", sink.received.Len(), n, err)
	}
}

func TestPayloadWriterIsLimitedToExplicitLocalRelays(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "192.0.2.1", "host.test"} {
		addr := net.ParseAddress(address)
		if usePayloadWriter(false, addr) {
			t.Fatal("Standard must use its existing writer")
		}
		if usePayloadWriter(true, addr) != (address == "127.0.0.1" || address == "::1") {
			t.Fatal("unexpected relay selection")
		}
	}
}
