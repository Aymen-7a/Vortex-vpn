package openvpn

import (
	"errors"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/rawfile"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Drain only packets already queued by the stack. Never wait for a batch to
// fill: DNS, interactive traffic and ACKs must be sent immediately. Each IP
// packet stays one datagram on the OpenVPN 3 private socketpair.
const burstSize = 16

// Keep a full-size slot even if an IP datagram exceeds the negotiated MTU.
// The buffers are private to the receiver and reused for the tunnel lifetime.
const receiveSlots = 8

type receiveBatch struct {
	data    [][]byte
	vectors []unix.Iovec
	headers []rawfile.MMsgHdr
	single  bool
}

func newReceiveBatch(single bool) *receiveBatch {
	n := receiveSlots
	// rawfile.MMsgHdr contains 64-bit ABI padding. Keep the existing
	// datagram read on 32-bit ARM and when batching isn't supported.
	if single || strconv.IntSize != 64 {
		n = 1
	}
	b := &receiveBatch{
		data:    make([][]byte, n),
		vectors: make([]unix.Iovec, n),
		headers: make([]rawfile.MMsgHdr, n),
		single:  n == 1,
	}
	for i := range b.data {
		b.data[i] = make([]byte, 65536)
		b.vectors[i].Base = &b.data[i][0]
		b.vectors[i].SetLen(len(b.data[i]))
		b.headers[i].Msg.Iov = &b.vectors[i]
		b.headers[i].Msg.SetIovlen(1)
	}
	return b
}

func (b *receiveBatch) read(conn syscall.RawConn) (int, error) {
	var count int
	var failure error
	err := conn.Read(func(fd uintptr) bool {
		for {
			if b.single {
				n, err := unix.Read(int(fd), b.data[0])
				switch err {
				case unix.EINTR:
					continue
				case unix.EAGAIN:
					return false
				case nil:
					b.headers[0].Len = uint32(n)
					b.headers[0].Msg.Flags = 0
					count = 1
				default:
					failure = err
				}
				return true
			}
			// Poll through RawConn so closing a tunnel wakes the reader.
			// MSG_DONTWAIT returns a lone DNS reply or ACK immediately.
			n, _, errno := unix.RawSyscall6(unix.SYS_RECVMMSG, fd,
				uintptr(unsafe.Pointer(&b.headers[0])), uintptr(len(b.headers)), unix.MSG_DONTWAIT, 0, 0)
			switch errno {
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				return false
			case unix.ENOSYS, unix.EOPNOTSUPP, unix.EPERM:
				b.single = true
				continue
			case 0:
				count = int(n)
				if count == 0 {
					failure = errors.New("empty OpenVPN receive batch")
				}
			default:
				failure = errno
			}
			return true
		}
	})
	if err != nil {
		return 0, err
	}
	return count, failure
}

func (t *tunnel) receive() {
	defer t.cancel()
	socket, ok := t.conn.(syscall.Conn)
	if !ok {
		return
	}
	conn, err := socket.SyscallConn()
	if err != nil {
		return
	}
	batch := newReceiveBatch(false)
	for {
		n, err := batch.read(conn)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			h := &batch.headers[i]
			if h.Msg.Flags&unix.MSG_TRUNC == 0 && h.Len <= uint32(len(batch.data[i])) {
				t.deliver(batch.data[i][:h.Len])
			}
		}
	}
}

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
