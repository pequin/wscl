// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package wscl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// timeout bounds every wait in these tests.
const timeout = 10 * time.Second

// noLeaks fails the test if goroutines started during it are still alive
// at the end.
func noLeaks(t *testing.T) {
	t.Helper()
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		deadline := time.Now().Add(timeout)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				buf := make([]byte, 1<<20)
				t.Errorf("goroutine leak: %d > %d\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

// connect creates a client for srv and connects it. The client is
// aborted at the end of the test.
func connect(t *testing.T, srv *wstest.Server, opts ...Option) *WebSocket {
	t.Helper()
	ws := New(srv.URL, opts...)
	if err := ws.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = ws.Abort()
		_ = ws.Wait()
	})
	return ws
}

// eventually waits until cond holds.
func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
	}
}

// recv waits for a value from c.
func recv[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(timeout):
		t.Fatal("timed out")
	}
	var zero T
	return zero
}

// async runs fn in a goroutine and returns its result channel.
func async(fn func() error) <-chan error {
	c := make(chan error, 1)
	go func() { c <- fn() }()
	return c
}

// until polls cond.
func until(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

// texts records text messages.
func texts(ws *WebSocket) <-chan string {
	c := make(chan string, 1024)
	ws.Listen.Text(func(msg []byte) { c <- string(msg) })
	return c
}

// echo is a handler that echoes data messages and answers Close.
func echo(c *wstest.Conn) {
	for {
		m, err := c.ReadMessage()
		if err != nil {
			return
		}
		switch m.Opcode {
		case frame.Close:
			code, reason, _ := frame.ParseClose(m.Payload)
			_ = c.WriteClose(code, string(reason))
			return
		case frame.Text, frame.Binary:
			if c.WriteMessage(m.Opcode, m.Payload, c.Compressed() && len(m.Payload) > 0) != nil {
				return
			}
		}
	}
}

func TestEcho(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, echo)
	ws := connect(t, srv)
	if !ws.IsConnected() {
		t.Fatal("IsConnected = false")
	}
	text := texts(ws)
	bin := make(chan []byte, 1)
	ws.Listen.Binary(func(msg []byte) { bin <- bytes.Clone(msg) })

	if err := ws.Send.Text([]byte("привет")); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, text); got != "привет" {
		t.Fatalf("text = %q", got)
	}
	if err := ws.Send.Binary([]byte{0, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if got := recv(t, bin); !bytes.Equal(got, []byte{0, 1, 2}) {
		t.Fatalf("binary = %v", got)
	}
	if err := ws.Send.Text([]byte{0xff}); err != ErrInvalidUTF8 {
		t.Fatalf("Send.Text(invalid) = %v", err)
	}
	if err := ws.Disconnect(); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
	if ws.IsConnected() {
		t.Fatal("IsConnected after Disconnect")
	}
}

func TestOutboundFragmentation(t *testing.T) {
	noLeaks(t)
	got := make(chan wstest.Message, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		m, err := c.ReadMessage()
		if err == nil {
			got <- m
		}
		c.Drain()
	})
	ws := connect(t, srv, MaxFrameSize(125))
	msg := bytes.Repeat([]byte("ab"), 500)
	if err := ws.Send.Binary(msg); err != nil {
		t.Fatal(err)
	}
	m := recv(t, got)
	if m.Opcode != frame.Binary || !bytes.Equal(m.Payload, msg) || m.Frames != 8 {
		t.Fatalf("got op %v, %d bytes in %d frames", m.Opcode, len(m.Payload), m.Frames)
	}
}

// TestInboundSizes: inbound messages of every length encoding and of any
// size (D15), plain and compressed; 256 MiB only without -short.
func TestInboundSizes(t *testing.T) {
	sizes := []int{0, 125, 126, 64 << 10, 16 << 20}
	if !testing.Short() {
		sizes = append(sizes, 256<<20)
	}
	for _, size := range sizes {
		for _, compressed := range []bool{false, true} {
			if compressed && size > 16<<20 {
				continue // the server side compresses slowly; 16 MiB covers it
			}
			t.Run(fmt.Sprintf("%d/deflate=%v", size, compressed), func(t *testing.T) {
				noLeaks(t)
				msg := make([]byte, size)
				for i := range msg {
					msg[i] = byte(i*7 + i>>10) // compressible, but not trivially
				}
				want := sha256.Sum256(msg)
				var cfg wstest.Config
				if compressed {
					cfg.Deflate = &deflate.Params{}
				}
				srv := wstest.NewServer(t, cfg, func(c *wstest.Conn) {
					_ = c.WriteMessage(frame.Binary, msg, compressed)
					c.Drain()
				})
				got := make(chan [32]byte, 1)
				lens := make(chan int, 1)
				ws := New(srv.URL)
				ws.Listen.Binary(func(m []byte) {
					lens <- len(m)
					got <- sha256.Sum256(m)
				})
				if err := ws.Connect(); err != nil {
					t.Fatal(err)
				}
				defer ws.Abort()
				if ws.Info().Compression.Enabled != compressed {
					t.Fatalf("compression %+v", ws.Info().Compression)
				}
				select {
				case n := <-lens:
					if n != size {
						t.Fatalf("got %d bytes, want %d", n, size)
					}
				case <-time.After(2 * time.Minute):
					t.Fatal("timed out")
				}
				if <-got != want {
					t.Fatal("payload differs")
				}
			})
		}
	}
}

func TestInboundFragmentation(t *testing.T) {
	noLeaks(t)
	pong := make(chan []byte, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteFrame(wstest.Frame{Opcode: frame.Text, Payload: []byte("при")[:3]})
		_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte("p1")})
		_ = c.WriteFrame(wstest.Frame{Opcode: frame.Continuation, Payload: []byte("при")[3:]})
		_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Continuation, Payload: []byte("вет")})
		m, err := c.ReadMessage()
		if err == nil && m.Opcode == frame.Pong {
			pong <- m.Payload
		}
		c.Drain()
	})
	ws := New(srv.URL)
	text := texts(ws)
	ping := make(chan string, 1)
	ws.Listen.Ping(func(msg []byte) { ping <- string(msg) })
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	if got := recv(t, text); got != "привет" {
		t.Fatalf("text = %q", got)
	}
	if got := recv(t, ping); got != "p1" {
		t.Fatalf("ping callback = %q", got)
	}
	if got := recv(t, pong); string(got) != "p1" {
		t.Fatalf("pong = %q", got)
	}
}

// TestPingBurst: every Ping of a burst gets its Pong, in order (D28,
// Autobahn 2.10).
func TestPingBurst(t *testing.T) {
	noLeaks(t)
	const n = 10
	pongs := make(chan []string, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		for i := range n {
			_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte(fmt.Sprintf("p%d", i))})
		}
		var got []string
		for range n {
			m, err := c.ReadMessage()
			if err != nil || m.Opcode != frame.Pong {
				break
			}
			got = append(got, string(m.Payload))
		}
		pongs <- got
		c.Drain()
	})
	ws := New(srv.URL)
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	got := recv(t, pongs)
	if len(got) != n {
		t.Fatalf("got %d Pongs: %q", len(got), got)
	}
	for i, p := range got {
		if want := fmt.Sprintf("p%d", i); p != want {
			t.Fatalf("Pong %d = %q, want %q", i, p, want)
		}
	}
}

// TestPongQueueOverflow: beyond pongQueue the newest Pong is replaced.
func TestPongQueueOverflow(t *testing.T) {
	var s session
	for i := range pongQueue + 4 {
		s.queuePong([]byte(fmt.Sprintf("p%d", i)))
	}
	if s.pongCount != pongQueue {
		t.Fatalf("count = %d", s.pongCount)
	}
	for i := range pongQueue {
		want := fmt.Sprintf("p%d", i)
		if i == pongQueue-1 {
			want = fmt.Sprintf("p%d", pongQueue+3)
		}
		j := (s.pongHead + i) % pongQueue
		if got := string(s.pongs[j][:s.pongLens[j]]); got != want {
			t.Fatalf("Pong %d = %q, want %q", i, got, want)
		}
	}
	// A full 125-byte payload survives.
	s = session{}
	big := bytes.Repeat([]byte{'x'}, frame.MaxControlPayload)
	s.queuePong(big)
	if !bytes.Equal(s.pongs[0][:s.pongLens[0]], big) {
		t.Fatal("125-byte payload truncated")
	}
}

func TestServerClose(t *testing.T) {
	noLeaks(t)
	echoed := make(chan uint16, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteClose(uint16(CloseGoingAway), "bye")
		code, _, _ := c.ExpectClose()
		echoed <- code
		c.Drain()
	})
	ws := connect(t, srv)
	err := ws.Wait()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != CloseGoingAway || ce.Reason != "bye" {
		t.Fatalf("Wait = %v", err)
	}
	if got := recv(t, echoed); got != uint16(CloseGoingAway) {
		t.Fatalf("echo code = %d", got)
	}
	if err := ws.Disconnect(); err != ErrNotConnected {
		t.Fatalf("Disconnect after end = %v", err)
	}
	if !reflect.DeepEqual(ws.Info(), Info{}) {
		t.Fatal("Info after end is not zero")
	}
}

func TestServerCloseWithoutCode(t *testing.T) {
	noLeaks(t)
	echoed := make(chan int, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteClose(0, "")
		m, err := c.ReadMessage()
		if err == nil && m.Opcode == frame.Close {
			echoed <- len(m.Payload)
		}
		c.Drain()
	})
	ws := connect(t, srv)
	var ce *CloseError
	if err := ws.Wait(); !errors.As(err, &ce) || ce.Code != CloseNoStatus {
		t.Fatalf("Wait = %v", err)
	}
	if n := recv(t, echoed); n != 0 {
		t.Fatalf("echo payload = %d bytes, want 0", n)
	}
}

func TestDisconnectWith(t *testing.T) {
	noLeaks(t)
	got := make(chan string, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		code, reason, _ := c.ExpectClose()
		got <- CloseCode(code).String() + " " + reason
		_ = c.WriteClose(code, reason)
		c.Drain()
	})
	ws := connect(t, srv)
	if err := ws.DisconnectWith(4001, "done"); err != nil {
		t.Fatal(err)
	}
	if s := recv(t, got); s != "4001 done" {
		t.Fatalf("server got %q", s)
	}
}

func TestDisconnectTimeout(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { c.Drain() })
	ws := connect(t, srv, CloseTimeout(100*time.Millisecond))
	start := time.Now()
	if err := ws.Disconnect(); err != ErrTimeout {
		t.Fatalf("Disconnect = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Disconnect took %v", d)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
}

// D19: Disconnect sends what was queued before it, then Close; messages
// queued later wait for the next session.
func TestDisconnectBoundary(t *testing.T) {
	noLeaks(t)
	gate := make(chan struct{})
	got := make(chan []string, 2)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		<-gate
		var msgs []string
		for {
			m, err := c.ReadMessage()
			if err != nil {
				return
			}
			if m.Opcode == frame.Close {
				msgs = append(msgs, "close")
				got <- msgs
				_ = c.WriteClose(1000, "")
				c.Drain()
				return
			}
			msgs = append(msgs, string(m.Payload))
		}
	})
	ws := connect(t, srv)
	for _, m := range []string{"a", "b", "c"} {
		_ = ws.Send.Text([]byte(m))
	}
	done := async(ws.Disconnect)
	until(t, func() bool { s := ws.sess; return s.isClosing() })
	_ = ws.Send.Text([]byte("late"))
	close(gate)
	if err := recv(t, done); err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	if s := strings.Join(recv(t, got), ","); s != "a,b,c,close" {
		t.Fatalf("server got %s", s)
	}
	if n, _ := ws.Send.Pending(); n != 1 {
		t.Fatalf("Pending = %d, want 1", n)
	}
	// The late message goes out in the next session.
	gate2 := make(chan struct{})
	close(gate2)
	gate = gate2
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := ws.Disconnect(); err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	if s := strings.Join(recv(t, got), ","); s != "late,close" {
		t.Fatalf("second session got %s", s)
	}
}

// D19: Clear during closing also removes the messages before the boundary.
func TestClearDuringClosing(t *testing.T) {
	noLeaks(t)
	gate := make(chan struct{})
	got := make(chan []string, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		<-gate
		var msgs []string
		for {
			m, err := c.ReadMessage()
			if err != nil {
				return
			}
			msgs = append(msgs, "m")
			if m.Opcode == frame.Close {
				got <- msgs
				_ = c.WriteClose(1000, "")
				c.Drain()
				return
			}
		}
	})
	ws := connect(t, srv, SendQueue(64<<20))
	// Enough data to fill the socket buffers: the writer stays busy.
	big := make([]byte, 4<<20)
	for range 8 {
		_ = ws.Send.Binary(big)
	}
	done := async(ws.Disconnect)
	until(t, func() bool { return ws.sess.isClosing() })
	n := ws.Send.Clear()
	close(gate)
	if err := recv(t, done); err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	msgs := recv(t, got)
	if n == 0 || len(msgs) != 8-n+1 {
		t.Fatalf("cleared %d, server got %v", n, msgs)
	}
	if p, _ := ws.Send.Pending(); p != 0 {
		t.Fatalf("Pending = %d", p)
	}
}

// D20: the server's Close stops the draining; the echo goes out at once.
func TestServerCloseDuringDrain(t *testing.T) {
	noLeaks(t)
	const count = 16
	got := make(chan int, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteClose(uint16(CloseGoingAway), "")
		n := 0
		for {
			m, err := c.ReadMessage()
			if err != nil {
				return
			}
			if m.Opcode == frame.Close {
				got <- n
				c.Drain()
				return
			}
			n++
		}
	})
	ws := New(srv.URL, SendQueue(64<<20))
	big := make([]byte, 4<<20)
	for range count {
		_ = ws.Send.Binary(big)
	}
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	disc := async(ws.Disconnect)
	if n := recv(t, got); n >= count {
		t.Fatalf("server got all %d messages before Close", n)
	}
	if err := recv(t, disc); err != nil && err != ErrNotConnected {
		t.Fatalf("Disconnect = %v", err)
	}
	var ce *CloseError
	if err := ws.Wait(); !errors.As(err, &ce) && err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
	if p, _ := ws.Send.Pending(); p == 0 {
		t.Fatal("queue is empty: the unsent messages were lost")
	}
}

// D21: nothing is sent after Close, not even a Pong.
func TestNothingAfterClose(t *testing.T) {
	noLeaks(t)
	after := make(chan error, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_, _, _ = c.ExpectClose()
		_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte("x")})
		_ = c.WriteClose(1000, "")
		_, err := c.ReadFrame()
		after <- err
	})
	ws := connect(t, srv)
	if err := ws.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, after); err != io.EOF {
		t.Fatalf("after Close the server read %v, want EOF", err)
	}
}

func TestProtocolErrors(t *testing.T) {
	hdr := func(b ...byte) []byte { return b }
	tests := []struct {
		name string
		raw  []byte
		code CloseCode
		err  error
	}{
		{"reserved opcode", hdr(0x83, 0), CloseProtocolError, ErrProtocol},
		{"reserved control opcode", hdr(0x8B, 0), CloseProtocolError, ErrProtocol},
		{"RSV1 without deflate", hdr(0xC1, 0), CloseProtocolError, ErrProtocol},
		{"RSV2", hdr(0xA1, 0), CloseProtocolError, ErrProtocol},
		{"masked", hdr(0x81, 0x80, 1, 2, 3, 4), CloseProtocolError, ErrProtocol},
		{"fragmented ping", hdr(0x09, 0), CloseProtocolError, ErrProtocol},
		{"long ping", append(hdr(0x89, 126, 0, 126), make([]byte, 126)...), CloseProtocolError, ErrProtocol},
		{"continuation first", hdr(0x80, 0), CloseProtocolError, ErrProtocol},
		{"text in text", hdr(0x01, 1, 'a', 0x81, 1, 'b'), CloseProtocolError, ErrProtocol},
		{"non-minimal 16", append(hdr(0x82, 126, 0, 1), 'x'), CloseProtocolError, ErrProtocol},
		{"non-minimal 64", append(hdr(0x82, 127, 0, 0, 0, 0, 0, 0, 0, 1), 'x'), CloseProtocolError, ErrProtocol},
		{"length MSB", hdr(0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0), CloseProtocolError, ErrProtocol},
		{"close 1 byte", hdr(0x88, 1, 3), CloseProtocolError, ErrProtocol},
		{"close code 1005", hdr(0x88, 2, 0x03, 0xED), CloseProtocolError, ErrProtocol},
		{"close code 999", hdr(0x88, 2, 0x03, 0xE7), CloseProtocolError, ErrProtocol},
		{"close reason not UTF-8", hdr(0x88, 3, 0x03, 0xE8, 0xff), CloseInvalidPayload, ErrInvalidUTF8},
		{"invalid text", hdr(0x81, 1, 0xff), CloseInvalidPayload, ErrInvalidUTF8},
		{"invalid text fragment", hdr(0x01, 1, 0xC0), CloseInvalidPayload, ErrInvalidUTF8},
		{"truncated text", hdr(0x81, 1, 0xD0), CloseInvalidPayload, ErrInvalidUTF8},
		{"truncated across fragments", hdr(0x01, 1, 0xD0, 0x80, 1, 'a'), CloseInvalidPayload, ErrInvalidUTF8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			noLeaks(t)
			got := make(chan uint16, 1)
			srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
				_ = c.WriteRaw(tt.raw)
				code, _, err := c.ExpectClose()
				if err == nil {
					got <- code
				}
				c.Drain()
			})
			ws := connect(t, srv)
			if err := ws.Wait(); !errors.Is(err, tt.err) {
				t.Fatalf("Wait = %v, want %v", err, tt.err)
			}
			if code := recv(t, got); code != uint16(tt.code) {
				t.Fatalf("Close code = %d, want %d", code, tt.code)
			}
		})
	}
}

// A frame header alone must not make the client allocate its length.
func TestHugeLength(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteRaw([]byte{0x82, 127, 0x40, 0, 0, 0, 0, 0, 0, 0, 'x'})
	})
	ws := connect(t, srv)
	if err := ws.Wait(); !errors.Is(err, ErrConnectionLost) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Wait = %v", err)
	}
}

func TestConnectionLost(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {})
	ws := connect(t, srv)
	if err := ws.Wait(); !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("Wait = %v", err)
	}
	if ws.IsConnected() {
		t.Fatal("IsConnected after loss")
	}
}

// An interrupted message stays in the queue and is sent whole next time.
func TestInterruptedMessageResent(t *testing.T) {
	noLeaks(t)
	got := make(chan wstest.Message, 2)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		m, err := c.ReadMessage()
		if err == nil {
			got <- m
		}
		c.Drain()
	})
	var dials atomic.Int32
	ws := New(srv.URL, MaxFrameSize(125), NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil || dials.Add(1) > 1 {
			return c, err
		}
		// The first session: the request and one frame, then writes fail.
		return &limitConn{Conn: c, writes: 2}, nil
	}))
	msg := bytes.Repeat([]byte("z"), 1000)
	_ = ws.Send.Binary(msg)
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := ws.Wait(); !errors.Is(err, ErrConnectionLost) {
		t.Fatalf("Wait = %v", err)
	}
	if n, b := ws.Send.Pending(); n != 1 || b != 1000 {
		t.Fatalf("Pending = %d, %d", n, b)
	}
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	if m := recv(t, got); !bytes.Equal(m.Payload, msg) || m.Frames != 8 {
		t.Fatalf("resent %d bytes in %d frames", len(m.Payload), m.Frames)
	}
	until(t, func() bool { n, _ := ws.Send.Pending(); return n == 0 })
}

// limitConn lets the first writes calls through, then fails Write. The
// session closes the socket itself after a write error.
type limitConn struct {
	net.Conn
	writes int32
	n      atomic.Int32
}

func (c *limitConn) Write(b []byte) (int, error) {
	if c.n.Add(1) > c.writes {
		return 0, errBroken
	}
	return c.Conn.Write(b)
}

func TestCompression(t *testing.T) {
	for _, tt := range []struct {
		name   string
		params *deflate.Params // nil: the server declines
		want   Compression
	}{
		{"declined", nil, Compression{}},
		{"context takeover", &deflate.Params{}, Compression{Enabled: true, ClientContextTakeover: true, ServerContextTakeover: true}},
		{"no context takeover", &deflate.Params{ClientNoContextTakeover: true, ServerNoContextTakeover: true}, Compression{Enabled: true}},
		{"server resets only", &deflate.Params{ServerNoContextTakeover: true}, Compression{Enabled: true, ClientContextTakeover: true}},
		{"client must reset", &deflate.Params{ClientNoContextTakeover: true}, Compression{Enabled: true, ServerContextTakeover: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			noLeaks(t)
			offer := make(chan string, 1)
			rsv1 := make(chan bool, 4)
			srv := wstest.NewServer(t, wstest.Config{Deflate: tt.params}, func(c *wstest.Conn) {
				offer <- c.Request.Header.Get("Sec-WebSocket-Extensions")
				for {
					f, err := c.ReadFrame()
					if err != nil || f.Opcode == frame.Close {
						return
					}
					rsv1 <- f.RSV1
				}
			})
			srv2 := wstest.NewServer(t, wstest.Config{Deflate: tt.params}, echo)
			ws := connect(t, srv)
			if got := ws.Info().Compression; got != tt.want {
				t.Fatalf("Info.Compression = %+v, want %+v", got, tt.want)
			}
			if got := recv(t, offer); got != "permessage-deflate" {
				t.Fatalf("offer = %q", got)
			}
			_ = ws.Send.Text([]byte("short"))
			_ = ws.Send.Text([]byte(strings.Repeat("long message ", 100)))
			if recv(t, rsv1) || recv(t, rsv1) != tt.want.Enabled {
				t.Fatal("want: short message plain, long message compressed if negotiated")
			}

			ws2 := connect(t, srv2)
			text := texts(ws2)
			for i := range 5 {
				msg := strings.Repeat("повтор ", 100+i)
				_ = ws2.Send.Text([]byte(msg))
				if got := recv(t, text); got != msg {
					t.Fatalf("echo %d mismatch", i)
				}
			}
		})
	}
}

// TestCompressorReleased: when nothing has been compressed for a while, the
// memory for it is free again, and what is sent afterwards still arrives.
func TestCompressorReleased(t *testing.T) {
	const clients = 100
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{Deflate: &deflate.Params{}}, func(c *wstest.Conn) {
		for {
			m, err := c.ReadMessage()
			if err != nil || m.Opcode == frame.Close {
				return
			}
			if c.WriteMessage(m.Opcode, m.Payload, false) != nil {
				return
			}
		}
	})
	heap := func() int64 {
		runtime.GC()
		runtime.GC() // what a sync.Pool holds
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	const keep = 500 * time.Millisecond
	all := make([]*WebSocket, clients)
	got := make([]<-chan string, clients)
	for i := range all {
		all[i] = connect(t, srv, idleCompressor(keep))
		got[i] = texts(all[i])
	}
	round := func(n int) {
		for i, ws := range all {
			msg := strings.Repeat(fmt.Sprintf("btcusdt@trade %d %d ", n, i), 50)
			if err := ws.Send.Text([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			if recv(t, got[i]) != msg {
				t.Fatalf("round %d: the echo differs", n)
			}
		}
	}
	round(0)
	time.Sleep(3 * keep)
	before := heap()
	for n := 1; n <= 3; n++ {
		round(n)
		held := heap()
		time.Sleep(3 * keep)
		after := heap()
		if held-before < clients*100<<10 {
			t.Skipf("the machine is too slow: only %d KiB held", (held-before)>>10)
		}
		if after-before > clients*50<<10 {
			t.Errorf("round %d: %d KiB per client while in use, and still %d afterwards", n, (held-before)>>10/clients, (after-before)>>10/clients)
		}
	}
}

// TestCompressorKept: as long as there is something to compress now and then,
// the window lasts, so that a repeated message costs next to nothing.
func TestCompressorKept(t *testing.T) {
	noLeaks(t)
	sizes := make(chan int, 16)
	srv := wstest.NewServer(t, wstest.Config{Deflate: &deflate.Params{}}, func(c *wstest.Conn) {
		for {
			f, err := c.ReadFrame()
			if err != nil || f.Opcode == frame.Close {
				return
			}
			if f.RSV1 {
				sizes <- len(f.Payload)
			}
		}
	})
	const keep = 600 * time.Millisecond
	ws := connect(t, srv, idleCompressor(keep))
	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "%d ", i*7919%100003)
	}
	send := func() int {
		if err := ws.Send.Text([]byte(b.String())); err != nil {
			t.Fatal(err)
		}
		return recv(t, sizes)
	}
	first := send()
	for i := range 6 { // twice as long as an unused one is kept
		time.Sleep(keep / 3)
		if n := send(); n > first/2 {
			t.Fatalf("message %d takes %d bytes, the first one %d: the window has gone", i, n, first)
		}
	}
	time.Sleep(3 * keep)
	if n := send(); n < first*9/10 {
		t.Errorf("after a pause %d bytes, the first one %d: the window is still there", n, first)
	}
}

func TestHandshakeRejected(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{Status: 403, Body: "nope"}, nil)
	ws := New(srv.URL)
	var he *HandshakeError
	if err := ws.Connect(); !errors.As(err, &he) || he.StatusCode != 403 || string(he.Body) != "nope" {
		t.Fatalf("Connect = %v", err)
	}
	if err := ws.Wait(); err != ErrNotConnected {
		t.Fatalf("Wait = %v", err)
	}
}

func TestNotConnected(t *testing.T) {
	ws := New("ws://127.0.0.1:1/")
	for name, fn := range map[string]func() error{
		"Disconnect": ws.Disconnect,
		"Abort":      ws.Abort,
		"Wait":       ws.Wait,
	} {
		if err := fn(); err != ErrNotConnected {
			t.Errorf("%s = %v", name, err)
		}
	}
	if ws.IsConnected() || !reflect.DeepEqual(ws.Info(), Info{}) {
		t.Error("not connected client reports a session")
	}
}

// D17: Disconnect and Abort during the handshake.
func TestAbortHandshake(t *testing.T) {
	for _, name := range []string{"Disconnect", "Abort"} {
		t.Run(name, func(t *testing.T) {
			noLeaks(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err == nil {
					_, _ = io.Copy(io.Discard, c)
					c.Close()
				}
			}()
			ws := New("ws://" + ln.Addr().String() + "/")
			conn := async(ws.Connect)
			until(t, func() bool { ws.mu.Lock(); defer ws.mu.Unlock(); return ws.connecting != nil })
			if err := ws.Connect(); err != ErrAlreadyConnected {
				t.Fatalf("second Connect = %v", err)
			}
			if err := ws.Wait(); err != ErrNotConnected {
				t.Fatalf("Wait = %v", err)
			}
			stop := ws.Disconnect
			if name == "Abort" {
				stop = ws.Abort
			}
			if err := stop(); err != nil {
				t.Fatalf("%s = %v", name, err)
			}
			if err := recv(t, conn); err != ErrAborted {
				t.Fatalf("Connect = %v", err)
			}
		})
	}
}

func TestHandshakeTimeout(t *testing.T) {
	noLeaks(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	ws := New("ws://"+ln.Addr().String()+"/", HandshakeTimeout(50*time.Millisecond))
	if err := ws.Connect(); err != ErrTimeout {
		t.Fatalf("Connect = %v", err)
	}
}

// D18: Connect during closing waits for the end of closing.
func TestConnectDuringClosing(t *testing.T) {
	noLeaks(t)
	release := make(chan struct{})
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		code, _, err := c.ExpectClose()
		if err != nil {
			return
		}
		<-release
		_ = c.WriteClose(code, "")
		c.Drain()
	})
	ws := connect(t, srv)
	if err := ws.Connect(); err != ErrAlreadyConnected {
		t.Fatalf("Connect while open = %v", err)
	}
	disc := async(ws.Disconnect)
	until(t, func() bool { return ws.sess.isClosing() })
	conn := async(ws.Connect)
	select {
	case err := <-conn:
		t.Fatalf("Connect returned %v before closing ended", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := recv(t, disc); err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	if err := recv(t, conn); err != nil {
		t.Fatalf("Connect = %v", err)
	}
	if !ws.IsConnected() {
		t.Fatal("not connected")
	}
	if err := ws.Disconnect(); err != nil {
		t.Fatalf("second Disconnect = %v", err)
	}
}

func TestAbort(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { c.Drain() })
	ws := connect(t, srv)
	if err := ws.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
	if err := ws.Abort(); err != ErrNotConnected {
		t.Fatalf("second Abort = %v", err)
	}
}

// Callbacks may call Disconnect; Wait returns only after the last callback.
func TestCallbacks(t *testing.T) {
	noLeaks(t)
	const count = 100
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		for i := range count {
			_ = c.WriteMessage(frame.Text, []byte{byte('0' + i%10)}, false)
		}
		_ = c.WriteMessage(frame.Text, []byte("stop"), false)
		echo(c)
	})
	ws := New(srv.URL, readQueue(1))
	var n atomic.Int32
	var after atomic.Bool
	disc := make(chan error, 1)
	waited := make(chan struct{})
	ws.Listen.Text(func(msg []byte) {
		select {
		case <-waited:
			after.Store(true)
		default:
		}
		if string(msg) == "stop" {
			disc <- ws.Disconnect()
			return
		}
		time.Sleep(100 * time.Microsecond)
		n.Add(1)
	})
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
	close(waited)
	if got := n.Load(); got != count {
		t.Fatalf("callbacks = %d, want %d", got, count)
	}
	if err := recv(t, disc); err != nil {
		t.Fatalf("Disconnect in callback = %v", err)
	}
	if after.Load() {
		t.Fatal("callback after Wait")
	}
}

func TestInfo(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{Subprotocol: "v2"}, echo)
	ws := connect(t, srv, Subprotocols("v1", "v2"))
	info := ws.Info()
	if info.Subprotocol != "v2" || info.Compression != (Compression{}) || info.LocalAddr == nil ||
		info.RemoteAddr == nil || info.ResponseHeader.Get("Upgrade") == "" {
		t.Fatalf("Info = %+v", info)
	}
}

func TestRepeatedDisconnect(t *testing.T) {
	noLeaks(t)
	release := make(chan struct{})
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		code, _, _ := c.ExpectClose()
		<-release
		_ = c.WriteClose(code, "")
		c.Drain()
	})
	ws := connect(t, srv)
	first := async(ws.Disconnect)
	until(t, func() bool { return ws.sess.isClosing() })
	second := async(func() error { return ws.DisconnectWith(4000, "ignored") })
	close(release)
	if a, b := recv(t, first), recv(t, second); a != nil || b != nil {
		t.Fatalf("Disconnect = %v, %v", a, b)
	}
}

// The connection breaks while Disconnect waits for the server's Close.
func TestDisconnectConnectionLost(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { _, _, _ = c.ExpectClose() })
	ws := connect(t, srv)
	if err := ws.Disconnect(); !errors.Is(err, ErrConnectionLost) || !errors.Is(err, io.EOF) {
		t.Fatalf("Disconnect = %v", err)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
}

// The server violates the protocol after our Close.
func TestDisconnectProtocolError(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_, _, _ = c.ExpectClose()
		_ = c.WriteRaw([]byte{0x83, 0})
		c.Drain()
	})
	ws := connect(t, srv)
	if err := ws.Disconnect(); !errors.Is(err, ErrConnectionLost) || !errors.Is(err, ErrProtocol) {
		t.Fatalf("Disconnect = %v", err)
	}
}

func TestAbortDuringDisconnect(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { c.Drain() })
	ws := connect(t, srv)
	disc := async(ws.Disconnect)
	until(t, func() bool { return ws.sess.isClosing() })
	if err := ws.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, disc); err != ErrConnectionLost {
		t.Fatalf("Disconnect = %v", err)
	}
}

func TestTruncatedFrames(t *testing.T) {
	for name, raw := range map[string][]byte{
		"one header byte":     {0x81},
		"extended length":     {0x82, 126, 0},
		"control payload":     {0x89, 5, 'a'},
		"data payload":        {0x82, 5, 'a'},
		"fragmented then EOF": {0x02, 1, 'a'},
	} {
		t.Run(name, func(t *testing.T) {
			noLeaks(t)
			srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { _ = c.WriteRaw(raw) })
			ws := connect(t, srv)
			err := ws.Wait()
			want := io.ErrUnexpectedEOF
			if name == "fragmented then EOF" {
				want = io.EOF
			}
			if !errors.Is(err, ErrConnectionLost) || !errors.Is(err, want) {
				t.Fatalf("Wait = %v", err)
			}
		})
	}
}

func TestCompressedErrors(t *testing.T) {
	params := &deflate.Params{ClientNoContextTakeover: true, ServerNoContextTakeover: true}
	for name, tt := range map[string]struct {
		send func(*wstest.Conn) error
		code CloseCode
		err  error
	}{
		"corrupt": {func(c *wstest.Conn) error {
			return c.WriteFrame(wstest.Frame{Fin: true, RSV1: true, Opcode: frame.Binary, Payload: []byte{0xff, 0xff}})
		}, CloseProtocolError, ErrProtocol},
		"invalid text": {func(c *wstest.Conn) error {
			return c.WriteMessage(frame.Text, []byte("ok\xff"), true)
		}, CloseInvalidPayload, ErrInvalidUTF8},
		"RSV1 on continuation": {func(c *wstest.Conn) error {
			_ = c.WriteFrame(wstest.Frame{Opcode: frame.Binary, Payload: []byte{0}})
			return c.WriteFrame(wstest.Frame{Fin: true, RSV1: true, Opcode: frame.Continuation, Payload: []byte{0}})
		}, CloseProtocolError, ErrProtocol},
	} {
		t.Run(name, func(t *testing.T) {
			noLeaks(t)
			got := make(chan uint16, 1)
			srv := wstest.NewServer(t, wstest.Config{Deflate: params}, func(c *wstest.Conn) {
				_ = tt.send(c)
				code, _, err := c.ExpectClose()
				if err == nil {
					got <- code
				}
				c.Drain()
			})
			ws := connect(t, srv)
			if err := ws.Wait(); !errors.Is(err, tt.err) {
				t.Fatalf("Wait = %v", err)
			}
			if code := recv(t, got); code != uint16(tt.code) {
				t.Fatalf("Close code = %d", code)
			}
		})
	}
}

// Abort releases a reader that waits for space in a full inbound queue.
func TestAbortFullReadQueue(t *testing.T) {
	for _, op := range []frame.Opcode{frame.Binary, frame.Ping, frame.Pong} {
		t.Run(fmt.Sprint(op), func(t *testing.T) { testAbortFullReadQueue(t, op) })
	}
}

func testAbortFullReadQueue(t *testing.T, third frame.Opcode) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		for range 2 {
			_ = c.WriteMessage(frame.Binary, make([]byte, 10), false)
		}
		_ = c.WriteMessage(third, make([]byte, 10), false)
		c.Drain()
	})
	ws := New(srv.URL, readQueue(1))
	block := make(chan struct{})
	entered := make(chan struct{}, 3)
	ws.Listen.Binary(func([]byte) { entered <- struct{}{}; <-block })
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	recv(t, entered)
	// The first message is in the callback, the second fills the queue,
	// the reader waits with the third.
	until(t, func() bool { ws.in.mu.Lock(); defer ws.in.mu.Unlock(); return ws.in.items.len() == 1 })
	if err := ws.Abort(); err != nil {
		t.Fatal(err)
	}
	close(block)
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
}

// failConn fails every Write once broken is set.
type failConn struct {
	net.Conn
	broken *atomic.Bool
}

var errBroken = errors.New("broken write")

func (c failConn) Write(b []byte) (int, error) {
	if c.broken.Load() {
		return 0, errBroken
	}
	return c.Conn.Write(b)
}

func TestWriteErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		server func(*wstest.Conn)
		client func(*WebSocket) error // returns the result to check
	}{
		"pong": {
			func(c *wstest.Conn) { _ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping}); c.Drain() },
			func(ws *WebSocket) error { return ws.Wait() },
		},
		"ping": {
			func(c *wstest.Conn) { c.Drain() },
			func(ws *WebSocket) error { _ = ws.Send.Ping(nil); return ws.Wait() },
		},
		"data": {
			func(c *wstest.Conn) { c.Drain() },
			func(ws *WebSocket) error { _ = ws.Send.Text(nil); return ws.Wait() },
		},
		"close": {
			func(c *wstest.Conn) { c.Drain() },
			func(ws *WebSocket) error { return ws.Disconnect() },
		},
	} {
		t.Run(name, func(t *testing.T) {
			noLeaks(t)
			var broken atomic.Bool
			srv := wstest.NewServer(t, wstest.Config{}, tt.server)
			ws := New(srv.URL, NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if name == "pong" {
					// The Ping arrives right after the handshake: break
					// every write after the request.
					return &limitConn{Conn: c, writes: 1}, nil
				}
				return failConn{c, &broken}, nil
			}))
			if err := ws.Connect(); err != nil {
				t.Fatal(err)
			}
			defer ws.Abort()
			broken.Store(true)
			if err := tt.client(ws); !errors.Is(err, ErrConnectionLost) || !errors.Is(err, errBroken) {
				t.Fatalf("result = %v", err)
			}
		})
	}
}

// The server turns the client away: a message, a Close with the reason, and
// the end of TCP, while the client is writing. The write fails first; the
// message and the reason must not be lost with it.
func TestCloseReasonAfterWriteError(t *testing.T) {
	for _, full := range []bool{false, true} { // with a full inbound queue, too
		t.Run(fmt.Sprintf("full=%v", full), func(t *testing.T) {
			noLeaks(t)
			const count = 20
			failed := make(chan struct{})
			srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
				<-failed
				for range count {
					_ = c.WriteMessage(frame.Text, []byte("too many requests"), false)
				}
				_ = c.WriteClose(1008, "limit")
				c.Drain()
			})
			var broken atomic.Bool
			opts := []Option{NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				return failConn{c, &broken}, err
			})}
			if full {
				opts = append(opts, readQueue(1))
			}
			ws := New(srv.URL, opts...)
			var got atomic.Int32
			ws.Listen.Text(func([]byte) {
				if full && got.Load() == 0 {
					time.Sleep(lastWords + lastWords/4) // the reader must not wait for this
				}
				got.Add(1)
			})
			if err := ws.Connect(); err != nil {
				t.Fatal(err)
			}
			broken.Store(true)
			_ = ws.Send.Text([]byte("subscribe"))
			eventually(t, func() bool { return !ws.IsConnected() })
			close(failed)

			err := ws.Wait()
			var ce *CloseError
			if !errors.As(err, &ce) || ce.Code != ClosePolicyViolation || ce.Reason != "limit" {
				t.Errorf("Wait = %v, want the server's Close", err)
			}
			if got.Load() != count {
				t.Errorf("%d messages delivered, want %d", got.Load(), count)
			}
			if n, _ := ws.Send.Pending(); n != 1 {
				t.Errorf("%d messages queued, want the one that was not sent", n)
			}
		})
	}
}

// The same over a real socket, with TLS and without: the server closes with
// our data unread, so TCP is reset. Only Linux is known to keep what had
// arrived before the reset, so elsewhere the reason may be lost.
func TestCloseReasonAfterReset(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("depends on what the system keeps after a reset")
	}
	h := httptest.NewTLSServer(nil) // for its certificate
	h.Close()
	for name, cfg := range map[string]wstest.Config{
		"ws":  {},
		"wss": {TLS: &tls.Config{Certificates: h.TLS.Certificates}},
	} {
		t.Run(name, func(t *testing.T) {
			for range 50 {
				srv, err := wstest.Start(cfg, func(c *wstest.Conn) {
					_, _ = c.ReadFrame()
					_ = c.WriteMessage(frame.Text, []byte("too many requests"), false)
					_ = c.WriteClose(1008, "limit")
				})
				if err != nil {
					t.Fatal(err)
				}
				ws := New(srv.URL, TLSConfig(&tls.Config{InsecureSkipVerify: true}))
				got := 0
				ws.Listen.Text(func([]byte) { got++ })
				if err := ws.Connect(); err != nil {
					t.Fatal(err)
				}
				for range 50 {
					_ = ws.Send.Text([]byte("subscribe"))
				}
				var ce *CloseError
				if err := ws.Wait(); !errors.As(err, &ce) || got != 1 {
					t.Fatalf("Wait = %v, %d messages; want the server's Close and 1", err, got)
				}
				srv.Close()
			}
		})
	}
}

// A write fails and nothing comes any more: the session ends by itself, and
// soon.
func TestWriteErrorThenSilence(t *testing.T) {
	for _, deadlines := range []bool{true, false} {
		t.Run(fmt.Sprintf("deadlines=%v", deadlines), func(t *testing.T) {
			noLeaks(t)
			srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) { c.Drain() })
			var broken atomic.Bool
			ws := New(srv.URL, NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if deadlines {
					return failConn{c, &broken}, err
				}
				return noDeadlines{failConn{c, &broken}}, err
			}))
			if err := ws.Connect(); err != nil {
				t.Fatal(err)
			}
			broken.Store(true)
			start := time.Now()
			_ = ws.Send.Text([]byte("x"))
			if err := ws.Wait(); !errors.Is(err, ErrConnectionLost) || !errors.Is(err, errBroken) {
				t.Errorf("Wait = %v, want the write error", err)
			}
			if d := time.Since(start); d > lastWords+time.Second {
				t.Errorf("it took %v", d)
			}
		})
	}
}

// noDeadlines is a connection of a custom dialer that has no deadlines.
type noDeadlines struct{ failConn }

func (c noDeadlines) SetReadDeadline(time.Time) error { return errors.New("not supported") }

// Connect right after Abort waits for the old session instead of reporting
// that it is still open; from a callback too, where Wait is not allowed.
func TestConnectAfterAbort(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteMessage(frame.Text, []byte("hi"), false)
		c.Drain()
	})
	ws := New(srv.URL)
	for i := range 200 {
		if err := ws.Connect(); err != nil {
			t.Fatalf("Connect %d = %v", i, err)
		}
		_ = ws.Abort()
	}
	_ = ws.Wait()

	left := 50
	done := make(chan error, 1)
	ws.Listen.Text(func([]byte) {
		if left--; left < 0 {
			return
		}
		_ = ws.Abort()
		if err := ws.Connect(); err != nil || left == 0 {
			done <- err
			left = 0
		}
	})
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, done); err != nil {
		t.Errorf("Connect from a callback = %v", err)
	}
	_ = ws.Abort()
	_ = ws.Wait()
}

// A Close with a code that must not be sent is a violation, but the error
// tells what the server wanted to say.
func TestInvalidCloseCodeIsReported(t *testing.T) {
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Close, Payload: frame.AppendClose(nil, 1006, "maintenance")})
		c.Drain()
	})
	ws := connect(t, srv)
	if err := ws.Wait(); !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "1006") || !strings.Contains(err.Error(), "maintenance") {
		t.Errorf("Wait = %v", err)
	}
}
