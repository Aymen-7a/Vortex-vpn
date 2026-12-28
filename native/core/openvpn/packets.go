package openvpn

import (
	"errors"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/rawfile"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Drain only packets already queued by the stack. Never wait for a batch to
// fill: DNS, interactive traffic and ACKs must be sent immediately. Each IP
// packet stays one datagram on the OpenVPN 3 private socketpair.
const burstSize = 16

type packetBatch struct {
	packets [burstSize]*stack.PacketBuffer
	vectors [burstSize][]unix.Iovec
	headers [burstSize]rawfile.MMsgHdr
	single  bool
}

func (b *packetBatch) add(i int, p *stack.PacketBuffer) {
	b.packets[i] = p
	parts, skip := p.AsViewList()
	vec := b.vectors[i][:0]
	for v := parts.Front(); v != nil; v = v.Next() {
		data := v.AsSlice()
		if skip >= len(data) {
			skip -= len(data)
			continue
		}
		vec = rawfile.AppendIovecFromBytes(vec, data[skip:], rawfile.MaxIovs)
		skip = 0
	}
	b.vectors[i] = vec
	if len(vec) > 0 {
		b.headers[i].Msg.Iov = &vec[0]
		b.headers[i].Msg.SetIovlen(len(vec))
	}
}

func (b *packetBatch) release(n int) {
	for i := 0; i < n; i++ {
		clear(b.vectors[i])
		b.headers[i] = rawfile.MMsgHdr{}
		b.packets[i].DecRef()
		b.packets[i] = nil
	}
}

func (b *packetBatch) write(conn syscall.RawConn, n int) error {
	var failure error
	sent := 0
	err := conn.Write(func(fd uintptr) bool {
		for sent < n {
			var errno unix.Errno
			num := 1
			// The pinned rawfile.MMsgHdr includes 64-bit alignment padding.
			// Use one writev per datagram on 32-bit ARM.
			if strconv.IntSize == 64 && n-sent > 1 && !b.single {
				num, errno = rawfile.NonBlockingSendMMsg(int(fd), b.headers[sent:n])
				if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP || errno == unix.EPERM {
					b.single = true
					continue
				}
			} else {
				errno = rawfile.NonBlockingWriteIovec(int(fd), b.vectors[sent])
			}
			switch errno {
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				return false // resume at first unsent packet after poll
			case 0:
				if num <= 0 {
					failure = errors.New("empty OpenVPN packet write")
					return true
				}
				sent += num
			default:
				failure = errno
				return true
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	return failure
}

func (t *tunnel) send() {
	defer t.cancel()
	socket, ok := t.conn.(syscall.Conn)
	if !ok {
		return
	}
	conn, err := socket.SyscallConn()
	if err != nil {
		return
	}
	var burst packetBatch
	for {
		p := t.ep.ReadContext(t.ctx)
		if p == nil {
			return
		}
		n := 0
		for p != nil {
			if p.Size() > 0 {
				burst.add(n, p)
				n++
			} else {
				p.DecRef()
			}
			if n == burstSize {
				break
			}
			p = t.ep.Read()
		}
		err = burst.write(conn, n)
		burst.release(n)
		if err != nil {
			return
		}
	}
}
