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
	"math"
	"sync"

	"github.com/pequin/wscl/internal/frame"
)

// noBoundary lets the writer take every queued message.
const noBoundary = math.MaxUint64

// outMsg is a queued outbound message: the original payload, not frames.
// Framing, compression and masking happen in the writer for every attempt,
// in the context of the current session (D14).
type outMsg struct {
	seq  uint64 // order of acceptance; the closing boundary compares it
	op   frame.Opcode
	data []byte
}

// outQueue is the outbound queue of a WebSocket. It outlives sessions
// (D14): messages leave it only after the writer commits them, or through
// Clear. User control frames (Send.Ping/Send.Pong) have their own lane,
// which the writer serves before data; both lanes share the byte limit.
//
// The writer peeks at the head of a lane, which marks it in flight, writes
// it, and commits it once the kernel has accepted its last byte. release
// clears the in-flight marks when a session ends, so an interrupted
// message is sent again from the start.
type outQueue struct {
	mu    sync.Mutex
	limit int64 // soft: a message of any size enters an empty queue
	bytes int64
	seq   uint64 // seq of the next accepted message

	ctrl, data                 deque[outMsg]
	ctrlInFlight, dataInFlight bool

	// wake tells the writer that something was queued. Capacity 1: many
	// signals collapse into one and a sender never blocks.
	wake chan struct{}
}

func newOutQueue(limit int64) *outQueue {
	return &outQueue{limit: limit, wake: make(chan struct{}, 1)}
}

// push copies msg into the queue. It returns ErrSendQueueFull if the queue
// is not empty and msg would exceed the limit.
func (q *outQueue) push(op frame.Opcode, msg []byte) error {
	m := outMsg{op: op, data: append([]byte(nil), msg...)}
	q.mu.Lock()
	if q.ctrl.len()+q.data.len() > 0 && q.bytes+int64(len(msg)) > q.limit {
		q.mu.Unlock()
		return ErrSendQueueFull
	}
	m.seq = q.seq
	q.seq++
	q.bytes += int64(len(msg))
	if op.IsControl() {
		q.ctrl.push(m)
	} else {
		q.data.push(m)
	}
	q.mu.Unlock()
	q.signal()
	return nil
}

// signal wakes the writer without blocking.
func (q *outQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// mark returns the boundary for Disconnect: messages accepted before this
// call have seq below it (D19).
func (q *outQueue) mark() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.seq
}

// peekCtrl returns the head of the control lane if its seq is below
// boundary and marks it in flight. The returned message stays valid until
// commitCtrl or release.
func (q *outQueue) peekCtrl(boundary uint64) (outMsg, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.ctrl.len() == 0 || q.ctrl.front().seq >= boundary {
		return outMsg{}, false
	}
	q.ctrlInFlight = true
	return *q.ctrl.front(), true
}

// commitCtrl removes the control message returned by peekCtrl.
func (q *outQueue) commitCtrl() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.ctrlInFlight {
		return
	}
	q.bytes -= int64(len(q.ctrl.front().data))
	q.ctrl.pop()
	q.ctrlInFlight = false
}

// peekData returns the head of the data lane if its seq is below boundary
// and marks it in flight.
func (q *outQueue) peekData(boundary uint64) (outMsg, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.data.len() == 0 || q.data.front().seq >= boundary {
		return outMsg{}, false
	}
	q.dataInFlight = true
	return *q.data.front(), true
}

// commitData removes the data message returned by peekData.
func (q *outQueue) commitData() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.dataInFlight {
		return
	}
	q.bytes -= int64(len(q.data.front().data))
	q.data.pop()
	q.dataInFlight = false
}

// has reports whether either lane holds a message below boundary. Unlike
// peek, it does not mark anything in flight.
func (q *outQueue) has(boundary uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return (q.ctrl.len() > 0 && q.ctrl.front().seq < boundary) ||
		(q.data.len() > 0 && q.data.front().seq < boundary)
}

// release clears the in-flight marks at the end of a session. The messages
// stay at the head of their lanes and go out first in the next session.
func (q *outQueue) release() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ctrlInFlight, q.dataInFlight = false, false
}

// clear removes every message that is not in flight and returns how many
// were removed (Send.Clear).
func (q *outQueue) clear() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, l := range []struct {
		f        *deque[outMsg]
		inFlight bool
	}{{&q.ctrl, q.ctrlInFlight}, {&q.data, q.dataInFlight}} {
		keep := 0
		if l.inFlight {
			keep = 1
		}
		if l.f.len() > keep {
			n += l.f.truncate(keep)
		}
	}
	q.bytes = 0
	if q.ctrlInFlight {
		q.bytes += int64(len(q.ctrl.front().data))
	}
	if q.dataInFlight {
		q.bytes += int64(len(q.data.front().data))
	}
	if n > 0 {
		q.signal() // a closing writer may now be able to send Close (D19)
	}
	return n
}

// pending returns the number of queued messages and their total payload,
// including messages in flight.
func (q *outQueue) pending() (int, int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.ctrl.len() + q.data.len(), q.bytes
}
