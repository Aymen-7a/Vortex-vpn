// This file is copied into the private Xray module during the Vortex build.
package splithttp

import (
	"io"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// Only use this writer for packet uploads through a local V2Ray payload relay.
func usePayloadWriter(enabled bool, address net.Address) bool {
	return enabled && address != nil && address.Family().IsIP() && address.IP().IsLoopback()
}

type payloadSink interface {
	buf.Writer
	io.Closer
}

type payloadUploadWriter struct{ payloadSink }

func (w payloadUploadWriter) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		n := min(len(data), buf.Size)
		part := buf.New()
		copy(part.Extend(int32(n)), data[:n])
		// WriteMultiBuffer transfers ownership. The receiving goroutine may
		// release part before the call returns, so never read its Len here.
		if err := w.WriteMultiBuffer(buf.MultiBuffer{part}); err != nil {
			return written, err
		}
		written += n
		data = data[n:]
	}
	return written, nil
}
