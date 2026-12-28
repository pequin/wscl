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
	"context"
	"flag"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/chaos"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// The full R3 run: go test -run TestLifecycle -lifecycle.cycles=10000.
var lifecycleCycles = flag.Int("lifecycle.cycles", 0, "Connect cycles per lifecycle test (0: 1000, or 100 with -short)")

// openFDs counts the open file descriptors of the process, or -1 where
// /proc is not available.
func openFDs() int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(fds)
}

func heapInuse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapInuse
}

// R3: repeated sessions leave no goroutines, descriptors or memory behind.
func TestLifecycle(t *testing.T) {
	cycles := *lifecycleCycles
	if cycles == 0 {
		cycles = 1000
		if testing.Short() {
			cycles = 100
		}
	}
	for _, mode := range []string{"disconnect", "cut"} {
		t.Run(mode, func(t *testing.T) {
			noLeaks(t)
			srv := wstest.NewServer(t, wstest.Config{Deflate: nil}, echo)
			p, url := proxied(t, srv)
			ws := New(url)
			text := texts(ws)
			cycle := func() {
				if err := ws.Connect(); err != nil {
					t.Fatalf("Connect: %v", err)
				}
				_ = ws.Send.Text([]byte("ping"))
				recv(t, text)
				switch mode {
				case "disconnect":
					if err := ws.Disconnect(); err != nil {
						t.Fatalf("Disconnect: %v", err)
					}
				case "cut":
					p.Cut(chaos.RST)
					if err := ws.Wait(); err == ErrClosed {
						t.Fatalf("Wait = %v", err)
					}
				}
				_ = ws.Wait()
			}
			warm := min(100, cycles)
			for range warm {
				cycle()
			}
			until(t, func() bool { return p.Conns() == 0 })
			fds, heap := openFDs(), heapInuse()
			for range cycles {
				cycle()
			}
			until(t, func() bool { return p.Conns() == 0 })
			if got := openFDs(); got > fds {
				t.Errorf("file descriptors: %d → %d", fds, got)
			}
			after := heapInuse()
			// ±10% (R3), with a floor for the noise of a small test heap.
			if limit := max(heap/10, 512<<10); after > heap+limit {
				t.Errorf("heap in use: %d → %d after %d cycles", heap, after, cycles)
			}
			t.Logf("%d cycles: heap %d → %d, fds %d", cycles, heap, after, fds)
		})
	}
}

// probeConn records what the session writes and when the server's Ping
// arrives.
type probeConn struct {
	net.Conn
	armed atomic.Bool

	mu     sync.Mutex
	pinged bool
	after  int  // data frames started after the Ping arrived
	ponged bool // the Pong has started
	result chan int
}

func (c *probeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && c.armed.Load() {
		c.mu.Lock()
		c.pinged = true // the server sends nothing but the Ping
		c.mu.Unlock()
	}
	return n, err
}

func (c *probeConn) Write(b []byte) (int, error) {
	if len(b) > 0 && c.armed.Load() {
		op := frame.Opcode(b[0] & 0x0F)
		c.mu.Lock()
		switch {
		case !c.pinged || c.ponged:
		case op == frame.Pong:
			c.ponged = true
			c.result <- c.after
		case !op.IsControl():
			c.after++
		}
		c.mu.Unlock()
	}
	return c.Conn.Write(b)
}

// R9: with 50 MiB queued, the Pong goes out at most one data frame after
// the Ping arrives.
func TestPongPriority(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		got := 0
		pinged := false
		for {
			f, err := c.ReadFrame()
			if err != nil {
				return
			}
			got += len(f.Payload)
			if !pinged && got > 1<<20 {
				pinged = true
				_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte("now")})
			}
		}
	})
	probe := &probeConn{result: make(chan int, 1)}
	ws := New(srv.URL, SendQueue(64<<20), NetDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		probe.Conn = c
		return probe, err
	}))
	for range 50 {
		_ = ws.Send.Binary(make([]byte, 1<<20))
	}
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	probe.armed.Store(true)
	if n := recv(t, probe.result); n > 1 {
		t.Fatalf("%d data frames went out between the Ping and the Pong", n)
	}
}

// R9: Send makes at most one allocation (the copy of the payload).
func TestSendAllocs(t *testing.T) {
	ws := New("ws://example.com/")
	msg := make([]byte, 1024)
	for range 100 { // grow the deque first
		_ = ws.Send.Binary(msg)
	}
	ws.Send.Clear()
	allocs := testing.AllocsPerRun(1000, func() {
		_ = ws.Send.Binary(msg)
		if n, _ := ws.Send.Pending(); n >= 100 {
			ws.Send.Clear()
		}
	})
	if allocs > 1 {
		t.Fatalf("Send: %.2f allocations, want ≤ 1", allocs)
	}
}

// R9: an inbound message makes no allocation in the steady state, when
// the callbacks keep up: buffers come from the pool. The server sends
// batches and waits until the callbacks have taken each one.
func TestInboundAllocs(t *testing.T) {
	if testing.Short() {
		t.Skip("measures the whole process")
	}
	const (
		batch   = 8
		batches = 2000
	)
	raw := make([]byte, 0, batch*(4+200))
	for i := range batch {
		op := frame.Binary
		if i%2 == 0 {
			op = frame.Text
		}
		raw = frame.AppendHeader(raw, frame.Header{Fin: true, Opcode: op, Length: 200})
		for range 200 {
			raw = append(raw, 'x')
		}
	}
	var n atomic.Int64
	taken := make(chan struct{}, 1)
	cb := func([]byte) {
		if n.Add(1)%batch == 0 {
			taken <- struct{}{}
		}
	}
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		for range 2 * batches {
			if c.WriteRaw(raw) != nil {
				return
			}
			<-taken
		}
		c.Drain()
	})
	ws := New(srv.URL)
	ws.Listen.Text(cb)
	ws.Listen.Binary(cb)
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	// The first half warms up the pool; the second half is measured.
	until(t, func() bool { return n.Load() >= batch*batches })
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := n.Load()
	until(t, func() bool { return n.Load() == 2*batch*batches })
	runtime.ReadMemStats(&after)
	measured := float64(2*batch*batches - start)
	if per := float64(after.Mallocs-before.Mallocs) / measured; per > 0.05 {
		t.Fatalf("%.3f allocations per inbound message, want 0", per)
	}
}

// Many goroutines use the queue while another one connects, disconnects
// and aborts; nothing deadlocks, races or leaks.
func TestConcurrency(t *testing.T) {
	noLeaks(t)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		go func() {
			for i := 0; ; i++ {
				if c.WriteMessage(frame.Text, []byte("tick"), false) != nil {
					return
				}
				if i%100 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}()
		echo(c)
	})
	ws := New(srv.URL, CloseTimeout(time.Second))
	var received atomic.Int64
	ws.Listen.Text(func([]byte) { received.Add(1) })
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 64 {
		wg.Go(func() {
			msg := make([]byte, 1+g*37)
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				switch i % 10 {
				case 0:
					ws.Send.Clear()
				case 1:
					ws.Send.Pending()
					ws.IsConnected()
					ws.Info()
				case 2:
					_ = ws.Send.Ping([]byte("p"))
				default:
					_ = ws.Send.Binary(msg)
				}
			}
		})
	}
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = ws.Connect()
			time.Sleep(time.Millisecond)
			switch i % 3 {
			case 0:
				_ = ws.Disconnect()
				_ = ws.Wait()
			case 1:
				_ = ws.Abort()
				_ = ws.Wait()
			}
			// i%3 == 2: keep the session; the next Connect gets
			// ErrAlreadyConnected.
		}
	})
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()
	_ = ws.Abort()
	_ = ws.Wait()
	if received.Load() == 0 {
		t.Fatal("no message was delivered")
	}
}
