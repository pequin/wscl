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

package main

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// payload builds a message of at least 8 bytes whose content depends on
// seq, so that corruption is visible.
func payload(seq uint64, size int) []byte {
	b := make([]byte, max(size, 8))
	binary.BigEndian.PutUint64(b, seq)
	for i := 8; i < len(b); i++ {
		b[i] = byte(seq) + byte(i)
	}
	return b
}

func checkPayload(b []byte) (uint64, bool) {
	if len(b) < 8 {
		return 0, false
	}
	seq := binary.BigEndian.Uint64(b)
	for i := 8; i < len(b); i++ {
		if b[i] != byte(seq)+byte(i) {
			return seq, false
		}
	}
	return seq, true
}

// span is what one connection received from the client: the first and the
// last seq and their number. Only this is kept, so the soak process does
// not grow with the traffic.
type span struct {
	first, last uint64
	count       int64
}

// server is the server side of the soak: it streams numbered ticks to the
// client, pings it, and checks the client's numbered messages as they
// arrive.
type server struct {
	tick time.Duration

	mu       sync.Mutex
	spans    []span
	received int64
	active   int
	errors   []string // the first violations
	nerrors  int
}

func (s *server) violation(format string, args ...any) {
	s.nerrors++
	if len(s.errors) < 20 {
		s.errors = append(s.errors, fmt.Sprintf(format, args...))
	}
}

func (s *server) idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active == 0
}

func (s *server) handle(c *wstest.Conn) {
	s.mu.Lock()
	idx := len(s.spans)
	s.spans = append(s.spans, span{})
	s.active++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.active--
		s.mu.Unlock()
	}()

	stop := make(chan struct{})
	stopped := make(chan struct{})
	go s.stream(c, stop, stopped)
	stopStream := sync.OnceFunc(func() {
		close(stop)
		<-stopped
	})
	defer stopStream()

	for {
		m, err := c.ReadMessage()
		if err != nil {
			return
		}
		switch m.Opcode {
		case frame.Close:
			stopStream() // nothing may follow our Close
			_ = c.WriteClose(1000, "")
			c.Drain()
			return
		case frame.Binary:
			seq, ok := checkPayload(m.Payload)
			s.mu.Lock()
			sp := &s.spans[idx]
			switch {
			case !ok:
				s.violation("connection %d: corrupt payload of %d bytes", idx, len(m.Payload))
			case sp.count > 0 && seq <= sp.last:
				s.violation("connection %d: message %d after %d", idx, seq, sp.last)
			}
			if sp.count == 0 {
				sp.first = seq
			}
			sp.last = seq
			sp.count++
			s.received++
			s.mu.Unlock()
		}
	}
}

// stream sends numbered ticks and a Ping every 5 seconds until stop.
func (s *server) stream(c *wstest.Conn, stop <-chan struct{}, stopped chan<- struct{}) {
	defer close(stopped)
	t := time.NewTicker(s.tick)
	defer t.Stop()
	var seq uint64
	lastPing := time.Now()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if c.WriteMessage(frame.Text, tickPayload(seq), false) != nil {
			return
		}
		seq++
		if time.Since(lastPing) > 5*time.Second {
			lastPing = time.Now()
			if c.WriteFrame(wstest.Frame{Fin: true, Opcode: frame.Ping, Payload: []byte("soak")}) != nil {
				return
			}
		}
	}
}

// tickPayload is a text message with the tick number.
func tickPayload(seq uint64) []byte {
	return fmt.Appendf(nil, "tick %d", seq)
}

// checkOrder verifies that the connections received increasing seqs in
// accept order: messages leave the queue in order, so a later session
// never delivers an earlier message.
func (s *server) checkOrder() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last uint64
	seen := false
	for i, sp := range s.spans {
		if sp.count == 0 {
			continue
		}
		if seen && sp.first <= last {
			s.violation("connection %d starts with %d after %d", i, sp.first, last)
		}
		last, seen = sp.last, true
	}
}
