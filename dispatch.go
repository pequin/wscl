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
	"sync"
	"sync/atomic"
)

// inKind is the type of an inbound event.
type inKind uint8

const (
	evText inKind = iota
	evBinary
	evPing
	evPong
	evFunc // runs fn on the dispatcher: the end-of-session marker
)

// inEvent is an entry of the inbound queue.
type inEvent struct {
	kind inKind
	data []byte // from the buffer pool; returned after the callback
	fn   func()
}

// eventOverhead is what a queued event costs besides its payload: the entry
// itself, with room for the queue to grow, and the rounding of the payload's
// allocation. Without it a flood of tiny messages would take many times the
// limit, and one of empty messages would have no limit at all.
const eventOverhead = 64

// size is the share of the inbound limit that ev takes.
func (ev *inEvent) size() int64 {
	if ev.kind == evFunc {
		return 0
	}
	return int64(len(ev.data)) + eventOverhead
}

// callbacks holds the Listen.* functions. Each can be replaced at any time
// without locks on the hot path.
type callbacks struct {
	text, binary, ping, pong atomic.Pointer[func([]byte)]
}

func (c *callbacks) get(k inKind) func([]byte) {
	var p *func([]byte)
	switch k {
	case evText:
		p = c.text.Load()
	case evBinary:
		p = c.binary.Load()
	case evPing:
		p = c.ping.Load()
	case evPong:
		p = c.pong.Load()
	}
	if p == nil {
		return nil
	}
	return *p
}

// bufPool recycles message buffers between the reader and the dispatcher.
// A msg passed to a callback is valid only until the callback returns
// because its buffer goes back here.
type bufPool struct {
	mu   sync.Mutex
	free [][]byte
	held int // sum of the capacities in free
}

const (
	poolBuffers   = 16      // buffers kept at most
	poolMaxHeld   = 1 << 20 // bytes kept at most; the rest is left to the GC
	poolMinBuffer = 4 << 10 // capacity of a new buffer; smaller ones are not kept
)

// get returns an empty buffer.
func (p *bufPool) get() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.free); n > 0 {
		b := p.free[n-1]
		p.free[n-1] = nil
		p.free = p.free[:n-1]
		p.held -= cap(b)
		return b[:0]
	}
	return make([]byte, 0, poolMinBuffer)
}

// put returns b to the pool.
func (p *bufPool) put(b []byte) {
	if cap(b) < poolMinBuffer {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.free) < poolBuffers && p.held+cap(b) <= poolMaxHeld {
		p.free = append(p.free, b[:0])
		p.held += cap(b)
	}
}

// inQueue carries events from the reader to the dispatcher, which runs the
// callbacks one at a time on its own goroutine (invariant 1). It belongs to
// the WebSocket, so the events of a new session line up after the tail of
// the old one and callbacks never run in parallel, even across sessions.
//
// The dispatcher goroutine exists only while a session is active or events
// are queued: an idle WebSocket has no goroutines.
type inQueue struct {
	mu      sync.Mutex
	limit   int64 // of the sum of size(); soft: an event of any size enters an empty queue
	bytes   int64
	items   deque[inEvent]
	active  int  // sessions that have not pushed their end marker yet
	running bool // a dispatcher goroutine exists

	ready chan struct{} // reader → dispatcher: an event was queued
	space chan struct{} // dispatcher → reader: an event was taken

	cb   *callbacks
	pool *bufPool
}

func newInQueue(limit int64, cb *callbacks, pool *bufPool) *inQueue {
	return &inQueue{
		limit: limit,
		ready: make(chan struct{}, 1),
		space: make(chan struct{}, 1),
		cb:    cb,
		pool:  pool,
	}
}

// begin registers a session that will push events and an end marker.
func (q *inQueue) begin() {
	q.mu.Lock()
	q.active++
	q.mu.Unlock()
}

// push appends ev. While the queue is full it waits for the dispatcher to
// take an event, unless nolimit is closed (closing, D12). It returns false
// without queuing if abort is closed first. Either way ev.data belongs to
// the queue.
func (q *inQueue) push(ev inEvent, nolimit, abort <-chan struct{}) bool {
	size := ev.size()
	q.mu.Lock()
	if q.items.len() >= poolBuffers && cap(ev.data) > 2*len(ev.data) {
		// The callbacks lag, and the pool has no buffers left for the
		// messages that wait. Such a message keeps only what it needs.
		q.mu.Unlock()
		b := ev.data
		ev.data = bytes.Clone(b)
		q.pool.put(b)
		q.mu.Lock()
	}
	for q.items.len() > 0 && q.bytes+size > q.limit && !closed(nolimit) {
		if closed(abort) {
			q.mu.Unlock()
			q.pool.put(ev.data)
			return false
		}
		q.mu.Unlock()
		select {
		case <-q.space:
		case <-nolimit:
		case <-abort:
		}
		q.mu.Lock()
	}
	q.add(ev, size)
	return true
}

// end pushes the end-of-session marker fn, which never waits for space,
// and unregisters the session.
func (q *inQueue) end(fn func()) {
	q.mu.Lock()
	q.active--
	q.add(inEvent{kind: evFunc, fn: fn}, 0)
}

// add appends ev and wakes or starts the dispatcher. It is called with
// q.mu held and releases it.
func (q *inQueue) add(ev inEvent, size int64) {
	q.items.push(ev)
	q.bytes += size
	start := !q.running
	q.running = true
	q.mu.Unlock()
	if start {
		go q.dispatch()
	} else {
		signal(q.ready)
	}
}

// dispatch runs callbacks until the queue is empty and no session is
// active.
func (q *inQueue) dispatch() {
	for {
		q.mu.Lock()
		for q.items.len() == 0 {
			if q.active == 0 {
				q.running = false
				q.mu.Unlock()
				return
			}
			q.mu.Unlock()
			<-q.ready
			q.mu.Lock()
		}
		ev := q.items.pop()
		q.bytes -= ev.size()
		q.mu.Unlock()
		signal(q.space)

		if ev.kind == evFunc {
			ev.fn()
			continue
		}
		if f := q.cb.get(ev.kind); f != nil {
			f(ev.data)
		}
		q.pool.put(ev.data)
	}
}

// signal sends on a capacity-1 channel without blocking.
func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// closed reports whether c is closed. A nil channel is never closed.
func closed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}
