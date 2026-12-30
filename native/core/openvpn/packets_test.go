//go:build !android

package openvpn

import (
	"bytes"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestOpenVPNReceiveBurstAndClose(t *testing.T) {
	for _, single := range []bool{false, true} {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fds[1])
		file := os.NewFile(uintptr(fds[0]), "ovpn-receive")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		raw, err := conn.(syscall.Conn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		batch := newReceiveBatch(single)
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{1, receiveSlots, 3, 1} {
			var want [][]byte
			for i := 0; i < size; i++ {
				packet := bytes.Repeat([]byte{byte(i), byte(size)}, 200+i*97)
				if err := unix.Send(fds[1], packet, 0); err != nil {
					t.Fatal(err)
				}
				want = append(want, packet)
			}
			for len(want) > 0 {
				n, err := batch.read(raw)
				if err != nil || n < 1 || n > len(want) || (single && n != 1) {
					t.Fatalf("single=%t receive %d of %d: %v", single, n, len(want), err)
				}
				for i := range n {
					if !bytes.Equal(want[i], batch.data[i][:batch.headers[i].Len]) {
						t.Fatalf("datagram %d reordered, truncated or merged", i)
					}
				}
				want = want[n:]
			}
		}
		done := make(chan error, 1)
		go func() {
			_, err := batch.read(raw)
			done <- err
		}()
		conn.Close()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("closed virtual interface returned a packet")
			}
		case <-time.After(time.Second):
			t.Fatal("closing the VPN left its receiver blocked")
		}
	}
}

// Model poller wakeups with a real, small nonblocking datagram socket. A
// partial send must release neither the remaining vectors nor earlier data.
type testPoller struct {
	fd, peer  int
	delivered [][]byte
	wakeups   int
}

func (p *testPoller) Control(func(uintptr)) error   { return errors.ErrUnsupported }
func (p *testPoller) Read(func(uintptr) bool) error { return errors.ErrUnsupported }
func (p *testPoller) Write(fn func(uintptr) bool) error {
	for p.wakeups <= burstSize {
		complete := fn(uintptr(p.fd))
		for {
			data := make([]byte, 1500)
			n, err := unix.Read(p.peer, data)
			if err == unix.EAGAIN {
				break
			}
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			p.delivered = append(p.delivered, data[:n])
		}
		if complete {
			return nil
		}
		p.wakeups++
	}
	return errors.New("batch failed to make progress")
}

func TestOpenVPNPacketBurstOrderAndBackpressure(t *testing.T) {
	for _, single := range []bool{false, true} {
		var batch packetBatch
		batch.single = single
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fds[0])
		defer unix.Close(fds[1])
		if err = unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
			t.Fatal(err)
		}
		poll := &testPoller{fd: fds[0], peer: fds[1]}
		for round := 0; round < 2; round++ {
			var want [burstSize][]byte
			for i := range want {
				want[i] = bytes.Repeat([]byte{byte(i + 1 + round*burstSize)}, 1100+i)
				data := buffer.MakeWithData(want[i][:21])
				rest := buffer.MakeWithData(want[i][21:])
				data.Merge(&rest)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: data, ReserveHeaderBytes: 13})
				batch.add(i, pkt)
			}
			err = batch.write(poll, burstSize)
			batch.release(burstSize)
			if err != nil || len(poll.delivered) != burstSize || poll.wakeups == 0 {
				t.Fatalf("burst %v delivered %d wakeups %d: %v", single, len(poll.delivered), poll.wakeups, err)
			}
			for i, data := range poll.delivered {
				if !bytes.Equal(data, want[i]) || batch.packets[i] != nil || batch.headers[i].Msg.Iov != nil {
					t.Fatalf("packet %d altered or retained", i)
				}
			}
			poll.delivered = nil
			poll.wakeups = 0
		}
	}
}
