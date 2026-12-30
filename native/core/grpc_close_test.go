//go:build linux && !android

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
)

// Keep Send in flight until Close returns, as can happen with HTTP/2 flow control.
type pendingRPC[T any] struct {
	ctx                       context.Context
	writing, reading, release chan struct{}
	halfClosed                atomic.Bool
}

func (s *pendingRPC[T]) Context() context.Context { return s.ctx }
func (s *pendingRPC[T]) SendMsg(any) error        { return io.ErrClosedPipe }
func (s *pendingRPC[T]) RecvMsg(any) error        { return io.ErrClosedPipe }
func (s *pendingRPC[T]) Send(*T) error {
	close(s.writing)
	<-s.release
	return s.ctx.Err()
}
func (s *pendingRPC[T]) Recv() (*T, error) {
	close(s.reading)
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}
func (s *pendingRPC[T]) CloseSend() error {
	s.halfClosed.Store(true)
	return nil
}

func checkRPCClose[T any](t *testing.T, open func(*pendingRPC[T], context.CancelFunc) net.Conn) {
	parent, stop := context.WithCancel(context.Background())
	defer stop()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s := &pendingRPC[T]{ctx: ctx, writing: make(chan struct{}), reading: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(s.release) })
	defer release()
	c := open(s, cancel)
	results := make(chan error, 2)
	go func() { _, err := c.Write([]byte("test")); results <- err }()
	go func() { _, err := c.Read(make([]byte, 1)); results <- err }()
	deadline := time.After(4 * time.Second)
	for _, started := range []chan struct{}{s.writing, s.reading} {
		select {
		case <-started:
		case <-deadline:
			t.Fatal("RPC did not start")
		}
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline:
		t.Fatal("Close waited on a blocked sender")
	}
	if ctx.Err() == nil || parent.Err() != nil || s.halfClosed.Load() {
		t.Fatal("Close must cancel only this RPC without a concurrent CloseSend")
	}
	release()
	for range 2 {
		select {
		case err := <-results:
			if err == nil {
				t.Fatal("cancelled RPC reported success")
			}
		case <-deadline:
			t.Fatal("RPC remained blocked")
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGRPCStreamClose(t *testing.T) {
	t.Run("single", func(t *testing.T) {
		checkRPCClose(t, func(s *pendingRPC[encoding.Hunk], cancel context.CancelFunc) net.Conn {
			return encoding.NewHunkConn(s, cancel, nil)
		})
	})
	t.Run("multi", func(t *testing.T) {
		checkRPCClose(t, func(s *pendingRPC[encoding.MultiHunk], cancel context.CancelFunc) net.Conn {
			return encoding.NewMultiHunkConn(s, cancel, nil)
		})
	})
}
