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
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/chaos"
	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// proxied starts a chaos proxy in front of srv and returns it with the
// URL that goes through it.
func proxied(t *testing.T, srv *wstest.Server) (*chaos.Proxy, string) {
	t.Helper()
	target := strings.TrimSuffix(strings.TrimPrefix(srv.URL, "ws://"), "/")
	p, err := chaos.New(target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, "ws://" + p.Addr + "/"
}

// The frame parser and the decompressor see every possible split of the
// stream; pings go between the messages in both directions.
func TestChaosFragmentation(t *testing.T) {
	for name, params := range map[string]*deflate.Params{
		"plain":    nil,
		"takeover": {},
		"reset":    {ClientNoContextTakeover: true, ServerNoContextTakeover: true},
	} {
		t.Run(name, func(t *testing.T) {
			noLeaks(t)
			srv := wstest.NewServer(t, wstest.Config{Deflate: params}, func(c *wstest.Conn) {
				for {
					m, err := c.ReadMessage()
					if err != nil {
						return
					}
					switch m.Opcode {
					case frame.Close:
						_ = c.WriteClose(1000, "")
						c.Drain()
						return
					case frame.Text, frame.Binary:
						_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte("p")})
						if c.WriteMessage(m.Opcode, m.Payload, c.Compressed() && len(m.Payload) > 0) != nil {
							return
						}
					}
				}
			})
			p, url := proxied(t, srv)
			p.SetConfig(chaos.Config{Chunk: 7, Random: true})
			ws := New(url, MaxFrameSize(1000))
			bin := make(chan []byte, 1)
			pings := make(chan struct{}, 100)
			ws.Listen.Binary(func(msg []byte) { bin <- bytes.Clone(msg) })
			ws.Listen.Ping(func([]byte) { pings <- struct{}{} })
			if err := ws.Connect(); err != nil {
				t.Fatal(err)
			}
			rng := rand.New(rand.NewPCG(1, 2))
			for _, size := range []int{0, 1, 125, 126, 127, 511, 512, 999, 1000, 1001, 65535, 65536, 100_000} {
				msg := make([]byte, size)
				for i := range msg {
					msg[i] = byte('a' + rng.IntN(4)) // compressible
				}
				if err := ws.Send.Binary(msg); err != nil {
					t.Fatal(err)
				}
				if got := recv(t, bin); !bytes.Equal(got, msg) {
					t.Fatalf("size %d: echo mismatch (%d bytes)", size, len(got))
				}
				recv(t, pings)
			}
			if err := ws.Disconnect(); err != nil {
				t.Fatalf("Disconnect = %v", err)
			}
		})
	}
}

// The package never closes a silent connection by itself (D2); Disconnect
// is bounded by CloseTimeout, Abort always works.
func TestChaosHalfOpen(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, echo)
	p, url := proxied(t, srv)
	ws := New(url, CloseTimeout(100*time.Millisecond))
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	p.Freeze(chaos.Up)
	p.Freeze(chaos.Down)
	_ = ws.Send.Text([]byte("lost in the void"))
	time.Sleep(100 * time.Millisecond)
	if !ws.IsConnected() {
		t.Fatal("the package closed a silent connection by itself")
	}
	if err := ws.Disconnect(); err != ErrTimeout {
		t.Fatalf("Disconnect = %v", err)
	}

	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	p.Freeze(chaos.Up)
	p.Freeze(chaos.Down)
	if err := ws.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := ws.Wait(); err != ErrClosed {
		t.Fatalf("Wait = %v", err)
	}
}

func TestChaosCutInbound(t *testing.T) {
	for _, kind := range []chaos.Kind{chaos.FIN, chaos.RST} {
		t.Run(map[chaos.Kind]string{chaos.FIN: "FIN", chaos.RST: "RST"}[kind], func(t *testing.T) {
			noLeaks(t)
			start := make(chan struct{})
			srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
				<-start
				_ = c.WriteMessage(frame.Binary, make([]byte, 100_000), false)
				c.Drain()
			})
			p, url := proxied(t, srv)
			ws := New(url)
			if err := ws.Connect(); err != nil {
				t.Fatal(err)
			}
			p.CutAfter(chaos.Down, 5000, kind) // in the middle of the frame
			close(start)
			err := ws.Wait()
			want := io.ErrUnexpectedEOF
			if kind == chaos.RST {
				want = nil
			}
			if !errors.Is(err, ErrConnectionLost) || (want != nil && !errors.Is(err, want)) {
				t.Fatalf("Wait = %v", err)
			}
		})
	}
}

func TestChaosBlackHole(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, echo)
	p, url := proxied(t, srv)
	p.BlackHole(true)
	ws := New(url, HandshakeTimeout(100*time.Millisecond))
	if err := ws.Connect(); err != ErrTimeout {
		t.Fatalf("Connect = %v", err)
	}
	p.BlackHole(false)
	if err := ws.Connect(); err != nil {
		t.Fatalf("Connect after the hole = %v", err)
	}
	_ = ws.Abort()
}

// The server stops reading: Send hits the queue limit, nothing already
// queued is lost, and everything arrives once the stream moves again.
func TestChaosServerStopsReading(t *testing.T) {
	noLeaks(t)
	got := make(chan int, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		n := 0
		for {
			m, err := c.ReadMessage()
			if err != nil {
				return
			}
			if m.Opcode == frame.Close {
				got <- n
				_ = c.WriteClose(1000, "")
				c.Drain()
				return
			}
			n++
		}
	})
	p, url := proxied(t, srv)
	ws := New(url, SendQueue(1<<20))
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	p.Freeze(chaos.Up)
	msg := make([]byte, 64<<10)
	sent := 0
	deadline := time.Now().Add(timeout)
	for {
		err := ws.Send.Binary(msg)
		if err == ErrSendQueueFull {
			break
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("Send = %v after %d messages", err, sent)
		}
		sent++
		if sent%16 == 0 {
			time.Sleep(time.Millisecond) // let the socket buffers fill
		}
	}
	p.Unfreeze(chaos.Up)
	until(t, func() bool { n, _ := ws.Send.Pending(); return n == 0 })
	if err := ws.Disconnect(); err != nil {
		t.Fatalf("Disconnect = %v", err)
	}
	if n := recv(t, got); n != sent {
		t.Fatalf("server got %d of %d", n, sent)
	}
}
