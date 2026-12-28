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
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func setCB(p *atomic.Pointer[func([]byte)], f func([]byte)) { p.Store(&f) }

// waitIdle waits until the dispatcher goroutine has exited.
func waitIdle(t *testing.T, q *inQueue) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		q.mu.Lock()
		running := q.running
		q.mu.Unlock()
		if !running {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("dispatcher did not stop")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestDispatchOrderAndSkip(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(1<<20, cb, &bufPool{})
	var got []string
	var mu sync.Mutex
	rec := func(kind string) func([]byte) {
		return func(b []byte) {
			mu.Lock()
			got = append(got, kind+":"+string(b))
			mu.Unlock()
		}
	}
	setCB(&cb.text, rec("t"))
	setCB(&cb.binary, rec("b"))
	setCB(&cb.ping, rec("pi"))
	// No Pong callback: Pong events are skipped.
	done := make(chan struct{})
	q.begin()
	q.push(inEvent{kind: evText, data: []byte("1")}, nil, nil)
	q.push(inEvent{kind: evPong, data: []byte("2")}, nil, nil)
	q.push(inEvent{kind: evPing, data: []byte("3")}, nil, nil)
	q.push(inEvent{kind: evBinary, data: []byte("4")}, nil, nil)
	q.end(func() { close(done) })
	<-done
	waitIdle(t, q)
	if fmt.Sprint(got) != "[t:1 pi:3 b:4]" {
		t.Errorf("got %v", got)
	}
}

func TestDispatchCallbackReplacement(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(1<<20, cb, &bufPool{})
	var calls []string
	setCB(&cb.text, func(b []byte) {
		calls = append(calls, "old:"+string(b))
		// Replace itself from inside the callback; the next event sees it.
		setCB(&cb.text, func(b []byte) { calls = append(calls, "new:"+string(b)) })
	})
	done := make(chan struct{})
	q.begin()
	q.push(inEvent{kind: evText, data: []byte("a")}, nil, nil)
	q.push(inEvent{kind: evText, data: []byte("b")}, nil, nil)
	q.end(func() { close(done) })
	<-done
	if fmt.Sprint(calls) != "[old:a new:b]" {
		t.Errorf("calls %v", calls)
	}
	var nilFn func([]byte)
	cb.text.Store(&nilFn) // a stored nil function behaves like no callback
	if cb.get(evText) != nil || cb.get(evFunc) != nil {
		t.Error("nil callback returned as non-nil")
	}
}

func TestDispatchNeverParallel(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(1<<10, cb, &bufPool{})
	var inside, maxInside, count atomic.Int32
	setCB(&cb.binary, func([]byte) {
		n := inside.Add(1)
		if n > maxInside.Load() {
			maxInside.Store(n)
		}
		runtime.Gosched()
		count.Add(1)
		inside.Add(-1)
	})
	// Several "sessions" feed the queue at once, like an old session's
	// tail and a new one started from a callback.
	var wg sync.WaitGroup
	for range 4 {
		q.begin()
		wg.Go(func() {
			for range 500 {
				q.push(inEvent{kind: evBinary, data: make([]byte, 10)}, nil, nil)
			}
			q.end(func() {})
		})
	}
	wg.Wait()
	waitIdle(t, q)
	if maxInside.Load() != 1 || count.Load() != 2000 {
		t.Errorf("max parallel %d, calls %d", maxInside.Load(), count.Load())
	}
}

func TestDispatchBackpressure(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(10, cb, &bufPool{})
	release := make(chan struct{})
	setCB(&cb.text, func([]byte) { <-release })
	q.begin()

	// The first event goes to the (blocked) callback, the second fills the
	// queue softly, the third must wait.
	q.push(inEvent{kind: evText, data: make([]byte, 100)}, nil, nil)
	waitTaken := func() {
		for {
			q.mu.Lock()
			n := q.items.len()
			q.mu.Unlock()
			if n == 0 {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitTaken()
	q.push(inEvent{kind: evText, data: make([]byte, 100)}, nil, nil)
	pushed := make(chan bool)
	go func() { pushed <- q.push(inEvent{kind: evText, data: make([]byte, 1)}, nil, nil) }()
	select {
	case <-pushed:
		t.Fatal("push did not wait for space")
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{} // first callback returns; the second event is taken
	if !<-pushed {
		t.Fatal("push failed")
	}
	close(release)
	done := make(chan struct{})
	q.end(func() { close(done) })
	<-done
}

func TestDispatchNoLimitAndAbort(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(10, cb, &bufPool{})
	release := make(chan struct{})
	setCB(&cb.text, func([]byte) { <-release })
	q.begin()
	q.push(inEvent{kind: evText, data: make([]byte, 50)}, nil, nil)
	q.push(inEvent{kind: evText, data: make([]byte, 50)}, nil, nil)

	// Closing (D12): a closed nolimit channel lets the reader through.
	nolimit := make(chan struct{})
	result := make(chan bool)
	go func() { result <- q.push(inEvent{kind: evText, data: make([]byte, 50)}, nolimit, nil) }()
	time.Sleep(20 * time.Millisecond)
	close(nolimit)
	if !<-result {
		t.Fatal("nolimit push failed")
	}
	if !q.push(inEvent{kind: evText, data: make([]byte, 50)}, nolimit, nil) {
		t.Fatal("push with closed nolimit failed")
	}

	// Abort while waiting.
	abort := make(chan struct{})
	go func() { result <- q.push(inEvent{kind: evText, data: make([]byte, 50)}, nil, abort) }()
	time.Sleep(20 * time.Millisecond)
	close(abort)
	if <-result {
		t.Fatal("aborted push queued the event")
	}
	if q.push(inEvent{kind: evText, data: make([]byte, 50)}, nil, abort) {
		t.Fatal("push with closed abort queued the event")
	}
	close(release)
	done := make(chan struct{})
	q.end(func() { close(done) })
	<-done
	waitIdle(t, q)
}

func TestDispatcherStopsWhenIdle(t *testing.T) {
	cb := &callbacks{}
	q := newInQueue(1<<20, cb, &bufPool{})
	before := runtime.NumGoroutine()
	for range 100 {
		q.begin()
		q.push(inEvent{kind: evText, data: []byte("x")}, nil, nil)
		done := make(chan struct{})
		q.end(func() { close(done) })
		<-done
		waitIdle(t, q)
	}
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Errorf("goroutines %d, before %d", n, before)
	}
	// While a session is active the dispatcher waits instead of exiting.
	q.begin()
	q.push(inEvent{kind: evText, data: []byte("x")}, nil, nil)
	time.Sleep(20 * time.Millisecond)
	q.mu.Lock()
	running := q.running
	q.mu.Unlock()
	if !running {
		t.Error("dispatcher exited during an active session")
	}
	q.push(inEvent{kind: evText, data: []byte("y")}, nil, nil)
	done := make(chan struct{})
	q.end(func() { close(done) })
	<-done
	waitIdle(t, q)
	if q.bytes != 0 {
		t.Errorf("an empty queue counts %d bytes", q.bytes)
	}
}

func TestBufPool(t *testing.T) {
	var p bufPool
	b := p.get()
	if len(b) != 0 || cap(b) != poolMinBuffer {
		t.Fatalf("new buffer len %d cap %d", len(b), cap(b))
	}
	b = append(b, "data"...)
	p.put(b)
	if got := p.get(); len(got) != 0 || cap(got) != cap(b) || &got[:1][0] != &b[0] {
		t.Error("buffer not reused")
	}
	p.put(make([]byte, 0, poolMaxHeld+1))
	p.put(nil)
	if len(p.free) != 0 {
		t.Errorf("kept %d unsuitable buffers", len(p.free))
	}
	p.put(make([]byte, poolMinBuffer-1))
	if len(p.free) != 0 {
		t.Error("kept a buffer that is too small")
	}
	for range poolBuffers + 5 {
		p.put(make([]byte, poolMinBuffer))
	}
	if len(p.free) != poolBuffers {
		t.Errorf("kept %d buffers, max %d", len(p.free), poolBuffers)
	}
	for range poolBuffers {
		p.get()
	}
	if p.held != 0 || len(p.free) != 0 {
		t.Errorf("an empty pool holds %d bytes, %d buffers", p.held, len(p.free))
	}
	// Large buffers are limited by their sum.
	for range poolBuffers {
		p.put(make([]byte, poolMaxHeld/4))
	}
	if len(p.free) != 4 || p.held != poolMaxHeld {
		t.Errorf("kept %d large buffers, %d bytes, max %d", len(p.free), p.held, poolMaxHeld)
	}
}

// The inbound limit bounds the memory, whatever the size of the messages:
// many small ones must not take many times the limit, and empty ones must
// not be without a limit.
func TestInboundLimitCountsSmallMessages(t *testing.T) {
	for _, size := range []int{0, 1, 100, 3000} {
		const limit = 1 << 20
		q := newInQueue(limit, &callbacks{}, &bufPool{})
		q.running = true // no dispatcher: the callbacks hang
		abort := make(chan struct{})
		time.AfterFunc(300*time.Millisecond, func() { close(abort) })
		n := 0
		for q.push(inEvent{kind: evText, data: append(q.pool.get(), make([]byte, size)...)}, nil, abort) {
			if n++; n > limit {
				t.Fatalf("size %d: no limit", size)
			}
		}
		memory := cap(q.items.items) * int(unsafe.Sizeof(inEvent{}))
		for i := range q.items.len() {
			memory += cap(q.items.items[q.items.head+i].data)
		}
		if want := limit / (size + eventOverhead); n < want*9/10 || memory > 2*limit {
			t.Errorf("size %d: %d messages of about %d, %d bytes of memory with a limit of %d", size, n, want, memory, limit)
		}
	}
}

// What a burst needed is released once it is over.
func TestDequeReleasesBurst(t *testing.T) {
	var d deque[int]
	for i := range 10 * dequeKeep {
		d.push(i)
	}
	for i := range 10 * dequeKeep {
		if got := d.pop(); got != i {
			t.Fatalf("pop %d, want %d", got, i)
		}
	}
	if cap(d.items) > dequeKeep {
		t.Errorf("an empty deque keeps %d slots", cap(d.items))
	}
	d.push(1)
	if d.len() != 1 || d.pop() != 1 {
		t.Error("the deque is broken after the release")
	}
}
