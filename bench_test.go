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
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

var benchSizes = []int{64, 1 << 10, 64 << 10}

func sizeName(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%dMiB", n>>20)
	case n >= 1<<10:
		return fmt.Sprintf("%dKiB", n>>10)
	}
	return fmt.Sprintf("%dB", n)
}

// BenchmarkSend measures Send alone: validation, copy, queueing.
func BenchmarkSend(b *testing.B) {
	for _, size := range benchSizes {
		b.Run(sizeName(size), func(b *testing.B) {
			ws := New("ws://example.com/", SendQueue(1<<40))
			msg := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				_ = ws.Send.Binary(msg)
				if i%1024 == 1023 {
					ws.Send.Clear()
				}
			}
		})
	}
}

// BenchmarkOutbound measures the writer: framing, masking and writing to
// a loopback socket that the server drains.
func BenchmarkOutbound(b *testing.B) {
	for _, compressed := range []bool{false, true} {
		for _, size := range benchSizes {
			name := sizeName(size)
			var params *deflate.Params
			if compressed {
				name += "/deflate"
				params = &deflate.Params{}
			}
			b.Run(name, func(b *testing.B) {
				srv := wstest.NewServer(b, wstest.Config{Deflate: params}, func(c *wstest.Conn) { c.Drain() })
				ws := New(srv.URL, SendQueue(1<<40))
				if err := ws.Connect(); err != nil {
					b.Fatal(err)
				}
				defer ws.Abort()
				msg := make([]byte, size)
				for i := range msg {
					msg[i] = byte(i % 17) // compressible
				}
				b.SetBytes(int64(size))
				b.ResetTimer()
				for range b.N {
					for ws.Send.Binary(msg) == ErrSendQueueFull {
						runtime.Gosched()
					}
				}
				for {
					if n, _ := ws.Send.Pending(); n == 0 {
						break
					}
					time.Sleep(10 * time.Microsecond)
				}
			})
		}
	}
}

// BenchmarkInbound measures the reader and the dispatcher: a loopback
// stream of frames delivered to a callback.
func BenchmarkInbound(b *testing.B) {
	for _, size := range benchSizes {
		b.Run(sizeName(size), func(b *testing.B) {
			const perChunk = 64
			var chunk []byte
			for range perChunk {
				chunk = frame.AppendHeader(chunk, frame.Header{Fin: true, Opcode: frame.Binary, Length: uint64(size)})
				chunk = append(chunk, make([]byte, size)...)
			}
			total := (b.N + perChunk - 1) / perChunk * perChunk
			srv := wstest.NewServer(b, wstest.Config{}, func(c *wstest.Conn) {
				for range total / perChunk {
					if c.WriteRaw(chunk) != nil {
						return
					}
				}
				c.Drain()
			})
			ws := New(srv.URL)
			var n atomic.Int64
			done := make(chan struct{})
			ws.Listen.Binary(func([]byte) {
				if n.Add(1) == int64(total) {
					close(done)
				}
			})
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			if err := ws.Connect(); err != nil {
				b.Fatal(err)
			}
			<-done
			b.StopTimer()
			_ = ws.Abort()
		})
	}
}

// BenchmarkEcho measures a round trip: Send, server echo, callback.
func BenchmarkEcho(b *testing.B) {
	srv := wstest.NewServer(b, wstest.Config{}, echo)
	ws := New(srv.URL)
	got := make(chan struct{}, 1)
	ws.Listen.Binary(func([]byte) { got <- struct{}{} })
	if err := ws.Connect(); err != nil {
		b.Fatal(err)
	}
	defer ws.Abort()
	msg := make([]byte, 64)
	b.ReportAllocs()
	for b.Loop() {
		_ = ws.Send.Binary(msg)
		<-got
	}
}
