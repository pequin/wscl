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

import "sync/atomic"

// Listener registers callbacks for inbound messages.
//
// Rules for every callback:
//   - callbacks run sequentially on one goroutine and never in parallel,
//     across sessions too;
//   - they are called in the order the messages arrived on the wire; a Ping
//     or Pong that arrives between the fragments of a message is delivered
//     before that message;
//   - msg is valid only until the callback returns; keep a copy with
//     bytes.Clone;
//   - a callback may call any method except Wait;
//   - nil removes a callback; callbacks can be set and replaced at any time;
//   - messages without a callback are skipped;
//   - a slow callback delays only delivery: reading the socket and the
//     automatic Pong go on until the inbound queue (16 MiB) is full;
//   - a callback must keep up with the stream on average: while the queue
//     is full the socket is not read and server Pings are not seen, and a
//     server that requires a Pong (Binance: within a minute) closes the
//     connection.
type Listener struct {
	ws *WebSocket
}

func (l Listener) set(p func(*callbacks) *atomic.Pointer[func([]byte)], fn func(msg []byte)) {
	if l.ws == nil {
		fatal("Listener of a WebSocket not created by New")
		return
	}
	l.ws.check()
	if fn == nil {
		p(&l.ws.cb).Store(nil)
		return
	}
	p(&l.ws.cb).Store(&fn)
}

// Text sets the callback for text messages (opcode 0x1) of any size,
// reassembled from fragments, decompressed and checked to be valid UTF-8.
// A data frame of another message in the middle of a fragmented one is a
// protocol violation (RFC 6455 §5.4): Close 1002, Wait returns ErrProtocol.
func (l Listener) Text(fn func(msg []byte)) {
	l.set(func(c *callbacks) *atomic.Pointer[func([]byte)] { return &c.text }, fn)
}

// Binary sets the callback for binary messages (opcode 0x2) of any size,
// reassembled and decompressed.
func (l Listener) Binary(fn func(msg []byte)) {
	l.set(func(c *callbacks) *atomic.Pointer[func([]byte)] { return &c.binary }, fn)
}

// Ping sets the callback for server Pings (opcode 0x9), msg ≤ 125 bytes.
// The answering Pong does not depend on the callback: it was queued
// automatically before the callback, ahead of the data. Each Ping gets its
// own Pong, in order.
func (l Listener) Ping(fn func(msg []byte)) {
	l.set(func(c *callbacks) *atomic.Pointer[func([]byte)] { return &c.ping }, fn)
}

// Pong sets the callback for server Pongs (opcode 0xA), msg ≤ 125 bytes.
func (l Listener) Pong(fn func(msg []byte)) {
	l.set(func(c *callbacks) *atomic.Pointer[func([]byte)] { return &c.pong }, fn)
}
