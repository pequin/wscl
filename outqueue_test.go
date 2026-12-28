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
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"

	"github.com/pequin/wscl/internal/frame"
)

func TestOutQueueFIFOAndPriority(t *testing.T) {
	q := newOutQueue(1 << 20)
	for i, op := range []frame.Opcode{frame.Text, frame.Ping, frame.Binary, frame.Pong, frame.Text} {
		if err := q.push(op, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for {
		if m, ok := q.peekCtrl(noBoundary); ok {
			got = append(got, fmt.Sprintf("%d:%d", m.op, m.data[0]))
			q.commitCtrl()
			continue
		}
		if m, ok := q.peekData(noBoundary); ok {
			got = append(got, fmt.Sprintf("%d:%d", m.op, m.data[0]))
			q.commitData()
			continue
		}
		break
	}
	want := "[9:1 10:3 1:0 2:2 1:4]"
	if fmt.Sprint(got) != want {
		t.Errorf("order %v, want %s", got, want)
	}
	if n, b := q.pending(); n != 0 || b != 0 {
		t.Errorf("pending %d, %d", n, b)
	}
}

func TestOutQueueCopiesPayload(t *testing.T) {
	q := newOutQueue(100)
	msg := []byte("abc")
	if err := q.push(frame.Text, msg); err != nil {
		t.Fatal(err)
	}
	msg[0] = 'X'
	if m, _ := q.peekData(noBoundary); string(m.data) != "abc" {
		t.Errorf("queued %q", m.data)
	}
}

func TestOutQueueSoftLimit(t *testing.T) {
	q := newOutQueue(10)
	big := make([]byte, 100)
	if err := q.push(frame.Binary, big); err != nil {
		t.Fatalf("large message into an empty queue: %v", err)
	}
	if err := q.push(frame.Binary, nil); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("over limit: %v", err)
	}
	if err := q.push(frame.Ping, []byte("x")); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("control lane shares the limit: %v", err)
	}
	if n, b := q.pending(); n != 1 || b != 100 {
		t.Fatalf("pending %d, %d after rejection", n, b)
	}
	q.peekData(noBoundary)
	q.commitData()
	// Zero-length messages: the queue becomes non-empty after the first.
	if err := q.push(frame.Text, nil); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := q.push(frame.Text, make([]byte, 3)); err != nil {
			t.Fatal(err)
		}
	}
	if err := q.push(frame.Text, make([]byte, 2)); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("9+2 > 10 accepted: %v", err)
	}
	if err := q.push(frame.Text, make([]byte, 1)); err != nil {
		t.Fatalf("9+1 = 10 rejected: %v", err)
	}
}

func TestOutQueueSignal(t *testing.T) {
	q := newOutQueue(100)
	for range 5 {
		_ = q.push(frame.Text, []byte("x"))
	}
	select {
	case <-q.wake:
	default:
		t.Fatal("no wake signal")
	}
	select {
	case <-q.wake:
		t.Fatal("signals did not collapse")
	default:
	}
}

func TestOutQueueBoundary(t *testing.T) {
	q := newOutQueue(100)
	_ = q.push(frame.Text, []byte("a"))
	_ = q.push(frame.Ping, []byte("p"))
	b := q.mark()
	_ = q.push(frame.Text, []byte("b"))
	_ = q.push(frame.Pong, []byte("q"))

	if m, ok := q.peekCtrl(b); !ok || string(m.data) != "p" {
		t.Fatalf("ctrl before boundary: %q %v", m.data, ok)
	}
	q.commitCtrl()
	if _, ok := q.peekCtrl(b); ok {
		t.Fatal("ctrl after boundary returned")
	}
	if m, ok := q.peekData(b); !ok || string(m.data) != "a" {
		t.Fatalf("data before boundary: %q %v", m.data, ok)
	}
	q.commitData()
	if _, ok := q.peekData(b); ok {
		t.Fatal("data after boundary returned")
	}
	if n, _ := q.pending(); n != 2 {
		t.Fatalf("pending %d", n)
	}
	// The next session sends the rest.
	if m, ok := q.peekData(noBoundary); !ok || string(m.data) != "b" {
		t.Fatalf("next session: %q %v", m.data, ok)
	}
}

func TestOutQueueReleaseKeepsInterrupted(t *testing.T) {
	q := newOutQueue(100)
	_ = q.push(frame.Text, []byte("first"))
	_ = q.push(frame.Text, []byte("second"))
	q.peekData(noBoundary)
	q.release() // connection broke mid-message
	q.commitData()
	if m, ok := q.peekData(noBoundary); !ok || string(m.data) != "first" {
		t.Fatalf("interrupted message not first: %q", m.data)
	}
	q.release()
	q.commitCtrl() // no-op without peek
	if n, b := q.pending(); n != 2 || b != 11 {
		t.Fatalf("pending %d, %d", n, b)
	}
}

func TestOutQueueClearKeepsInFlight(t *testing.T) {
	q := newOutQueue(100)
	_ = q.push(frame.Text, []byte("aa"))
	_ = q.push(frame.Text, []byte("bbb"))
	_ = q.push(frame.Ping, []byte("p"))
	_ = q.push(frame.Pong, []byte("qq"))
	q.peekData(noBoundary)
	q.peekCtrl(noBoundary)
	if n := q.clear(); n != 2 {
		t.Fatalf("cleared %d, want 2", n)
	}
	if n, b := q.pending(); n != 2 || b != 3 {
		t.Fatalf("pending %d, %d; want 2, 3", n, b)
	}
	q.commitData()
	q.commitCtrl()
	if n, b := q.pending(); n != 0 || b != 0 {
		t.Fatalf("pending %d, %d", n, b)
	}
	if n := q.clear(); n != 0 {
		t.Fatalf("cleared %d from an empty queue", n)
	}
}

func TestDequeCompaction(t *testing.T) {
	var f deque[outMsg]
	for i := range 1000 {
		f.push(outMsg{seq: uint64(i)})
	}
	for want := uint64(0); f.len() > 0; want++ {
		if f.front().seq != want {
			t.Fatalf("front %d, want %d", f.front().seq, want)
		}
		f.pop()
		if f.head > 0 && f.head*2 > len(f.items)+64 {
			t.Fatalf("no compaction: head %d len %d", f.head, len(f.items))
		}
	}
}

// model is the reference for the randomized test.
type model struct {
	ctrl, data     []outMsg
	ctrlIn, dataIn bool
	seq            uint64
	limit          int64
}

func (m *model) bytes() int64 {
	var n int64
	for _, x := range append(append([]outMsg(nil), m.ctrl...), m.data...) {
		n += int64(len(x.data))
	}
	return n
}

func TestOutQueueModel(t *testing.T) {
	iterations := 2000
	if testing.Short() {
		iterations = 200
	}
	for seed := range uint64(iterations) {
		r := rand.New(rand.NewPCG(seed, 99))
		limit := int64(r.IntN(64) + 1)
		q := newOutQueue(limit)
		m := &model{limit: limit}
		boundary := uint64(noBoundary)
		for step := range 200 {
			fail := func(format string, args ...any) {
				t.Fatalf("seed %d step %d: "+format, append([]any{seed, step}, args...)...)
			}
			switch op := r.IntN(10); op {
			case 0, 1, 2:
				code := []frame.Opcode{frame.Text, frame.Binary, frame.Ping, frame.Pong}[r.IntN(4)]
				payload := bytes.Repeat([]byte{byte(step)}, r.IntN(20))
				err := q.push(code, payload)
				full := len(m.ctrl)+len(m.data) > 0 && m.bytes()+int64(len(payload)) > m.limit
				if full != errors.Is(err, ErrSendQueueFull) {
					fail("push %d bytes: err %v, model full %v", len(payload), err, full)
				}
				if !full {
					x := outMsg{seq: m.seq, op: code, data: payload}
					m.seq++
					if code.IsControl() {
						m.ctrl = append(m.ctrl, x)
					} else {
						m.data = append(m.data, x)
					}
				}
			case 3:
				got, ok := q.peekCtrl(boundary)
				wantOK := len(m.ctrl) > 0 && m.ctrl[0].seq < boundary
				if ok != wantOK || (ok && (got.seq != m.ctrl[0].seq || !bytes.Equal(got.data, m.ctrl[0].data))) {
					fail("peekCtrl = %v %v", got, ok)
				}
				if ok {
					m.ctrlIn = true
				}
			case 4:
				q.commitCtrl()
				if m.ctrlIn {
					m.ctrl, m.ctrlIn = m.ctrl[1:], false
				}
			case 5:
				got, ok := q.peekData(boundary)
				wantOK := len(m.data) > 0 && m.data[0].seq < boundary
				if ok != wantOK || (ok && (got.seq != m.data[0].seq || !bytes.Equal(got.data, m.data[0].data))) {
					fail("peekData = %v %v", got, ok)
				}
				if ok {
					m.dataIn = true
				}
			case 6:
				q.commitData()
				if m.dataIn {
					m.data, m.dataIn = m.data[1:], false
				}
			case 7:
				q.release()
				m.ctrlIn, m.dataIn = false, false
				boundary = noBoundary
			case 8:
				want := 0
				if len(m.ctrl) > 0 && !m.ctrlIn {
					want += len(m.ctrl)
					m.ctrl = nil
				} else if len(m.ctrl) > 1 {
					want += len(m.ctrl) - 1
					m.ctrl = m.ctrl[:1]
				}
				if len(m.data) > 0 && !m.dataIn {
					want += len(m.data)
					m.data = nil
				} else if len(m.data) > 1 {
					want += len(m.data) - 1
					m.data = m.data[:1]
				}
				if got := q.clear(); got != want {
					fail("clear = %d, want %d", got, want)
				}
			case 9:
				boundary = q.mark()
				if boundary != m.seq {
					fail("mark = %d, want %d", boundary, m.seq)
				}
			}
			n, b := q.pending()
			if n != len(m.ctrl)+len(m.data) || b != m.bytes() {
				fail("pending %d, %d; model %d, %d", n, b, len(m.ctrl)+len(m.data), m.bytes())
			}
		}
	}
}

// TestOutQueueConcurrent runs senders, Clear and Pending against a writer
// that drains the queue; run with -race.
func TestOutQueueConcurrent(t *testing.T) {
	q := newOutQueue(1 << 16)
	var senders sync.WaitGroup
	stop := make(chan struct{})
	var sent, received sync.Map
	for g := range 16 {
		senders.Go(func() {
			for i := range 500 {
				op := frame.Text
				if i%7 == 0 {
					op = frame.Ping
				}
				id := fmt.Sprintf("%d/%d", g, i)
				if q.push(op, []byte(id)) == nil {
					sent.Store(id, true)
				}
				if i%50 == 0 {
					q.pending()
				}
			}
		})
	}
	var clears int
	clearerDone := make(chan struct{})
	go func() {
		defer close(clearerDone)
		for {
			select {
			case <-stop:
				return
			default:
				clears += q.clear()
			}
		}
	}()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			if m, ok := q.peekCtrl(noBoundary); ok {
				received.Store(string(m.data), true)
				q.commitCtrl()
				continue
			}
			if m, ok := q.peekData(noBoundary); ok {
				received.Store(string(m.data), true)
				q.commitData()
				continue
			}
			select {
			case <-q.wake:
			case <-stop:
				return
			}
		}
	}()
	senders.Wait()
	close(stop)
	<-writerDone
	<-clearerDone
	n, b := q.pending()
	var nSent, nReceived int
	sent.Range(func(k, _ any) bool { nSent++; return true })
	received.Range(func(k, _ any) bool {
		if _, ok := sent.Load(k); !ok {
			t.Errorf("received %v that was never accepted", k)
		}
		nReceived++
		return true
	})
	if nReceived+clears+n != nSent {
		t.Errorf("sent %d = received %d + cleared %d + pending %d?", nSent, nReceived, clears, n)
	}
	if n == 0 && b != 0 {
		t.Errorf("empty queue with %d bytes", b)
	}
}
