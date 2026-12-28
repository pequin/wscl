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
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/chaos"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// The full R6 run: go test -run TestQueueModel -model.scenarios=10000.
var (
	modelScenarios = flag.Int("model.scenarios", 0, "queue model scenarios (0: 40, or 8 with -short)")
	modelSeed      = flag.Uint64("model.seed", 0, "base seed of the queue model (0: random)")
)

// recorder is the server side of the model: it numbers every complete
// message it receives, per connection.
type recorder struct {
	mu     sync.Mutex
	conns  [][]uint64 // seqs received, per connection in accept order
	active int
	bad    []string
}

func (r *recorder) handler(c *wstest.Conn) {
	r.mu.Lock()
	idx := len(r.conns)
	r.conns = append(r.conns, nil)
	r.active++
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
	}()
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
		case frame.Binary:
			seq, ok := checkPayload(m.Payload)
			r.mu.Lock()
			if !ok {
				r.bad = append(r.bad, fmt.Sprintf("corrupt payload of %d bytes", len(m.Payload)))
			}
			r.conns[idx] = append(r.conns[idx], seq)
			r.mu.Unlock()
		}
	}
}

func (r *recorder) idle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active == 0
}

// payload builds a message of size ≥ 8 bytes whose content depends on seq.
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

// modelStats sums the scenarios.
type modelStats struct {
	messages, received, cleared, lost, full int
	cuts                                    [2]int // FIN, RST
	aborts, disconnects, connects           int
	clean                                   int // scenarios without cuts and Abort
}

func TestQueueModel(t *testing.T) {
	n := *modelScenarios
	if n == 0 {
		n = 40
		if testing.Short() {
			n = 8
		}
	}
	base := *modelSeed
	if base == 0 {
		base = rand.Uint64()
	}
	noLeaks(t)
	var total modelStats
	for i := range n {
		seed := base + uint64(i)
		st, err := runModel(t, seed)
		if err != nil {
			t.Fatalf("scenario seed %d (-model.seed=%d -model.scenarios=1): %v", seed, seed, err)
		}
		total.messages += st.messages
		total.received += st.received
		total.cleared += st.cleared
		total.lost += st.lost
		total.full += st.full
		total.cuts[0] += st.cuts[0]
		total.cuts[1] += st.cuts[1]
		total.aborts += st.aborts
		total.disconnects += st.disconnects
		total.connects += st.connects
		total.clean += st.clean
	}
	t.Logf("base seed %d: %d scenarios, %+v", base, n, total)
}

// runModel runs one random scenario and checks the invariants of R6.
func runModel(t *testing.T, seed uint64) (st modelStats, err error) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	rec := &recorder{}
	srv := wstest.NewServer(t, wstest.Config{}, rec.handler)
	p, url := proxied(t, srv)
	if rng.IntN(2) == 0 {
		p.SetConfig(chaos.Config{Chunk: 1 + rng.IntN(4096), Random: true})
	}
	ws := New(url, CloseTimeout(2*time.Second), MaxFrameSize(125+rng.IntN(64<<10)))
	defer func() {
		_ = ws.Abort()
		_ = ws.Wait()
	}()

	// A clean scenario has no cuts and no Abort: nothing may be lost.
	clean := rng.IntN(4) == 0
	if clean {
		st.clean = 1
	}
	var (
		next     uint64   // seq of the next message
		live     []uint64 // accepted, not cleared, in order
		cleared  = map[uint64]bool{}
		abnormal bool // a session ended in a way that may lose messages in flight
	)
	size := func() int {
		switch r := rng.IntN(100); {
		case r < 70:
			return 8 + rng.IntN(200)
		case r < 95:
			return rng.IntN(64 << 10)
		default:
			return rng.IntN(1 << 20)
		}
	}

	steps := 20 + rng.IntN(80)
	for range steps {
		switch op := rng.IntN(100); {
		case op < 55:
			for range 1 + rng.IntN(5) {
				switch err := ws.Send.Binary(payload(next, size())); err {
				case nil:
					live = append(live, next)
					next++
					st.messages++
				case ErrSendQueueFull:
					st.full++
				default:
					return st, fmt.Errorf("Send: %v", err)
				}
			}
		case op < 62:
			n := ws.Send.Clear()
			if n > len(live) {
				return st, fmt.Errorf("Clear removed %d of %d live messages", n, len(live))
			}
			for _, s := range live[len(live)-n:] {
				cleared[s] = true
			}
			live = live[:len(live)-n]
			st.cleared += n
		case op < 77:
			if !ws.IsConnected() {
				// The previous session may still be closing (D18) or
				// dying after a cut that the client has not noticed yet.
				if err := ws.Connect(); err != nil && err != ErrAlreadyConnected {
					return st, fmt.Errorf("Connect: %v", err)
				}
				st.connects++
			}
		case op < 83:
			if err := ws.Disconnect(); err != nil && err != ErrNotConnected {
				abnormal = true // the connection broke while closing
			}
			st.disconnects++
		case op < 94 && clean:
			time.Sleep(time.Duration(rng.IntN(2000)) * time.Microsecond)
		case op < 86:
			if ws.Abort() == nil {
				abnormal = true
				st.aborts++
			}
		case op < 94:
			kind := chaos.FIN
			if rng.IntN(2) == 0 {
				kind = chaos.RST
			}
			if p.Conns() > 0 {
				p.CutAfter(chaos.Up, int64(rng.IntN(256<<10)), kind)
				abnormal = true
				st.cuts[kind]++
			}
		default:
			time.Sleep(time.Duration(rng.IntN(2000)) * time.Microsecond)
		}
	}

	// Flush: keep reconnecting until the queue is empty, then close
	// cleanly so that the server has read everything.
	deadline := time.Now().Add(timeout)
	for {
		if time.Now().After(deadline) {
			n, b := ws.Send.Pending()
			return st, fmt.Errorf("flush: %d messages (%d bytes) still queued", n, b)
		}
		n, _ := ws.Send.Pending()
		if n == 0 && ws.IsConnected() {
			if err := ws.Disconnect(); err == nil {
				break
			}
			abnormal = true
			continue
		}
		if !ws.IsConnected() {
			_ = ws.Wait()
			if err := ws.Connect(); err != nil && err != ErrAlreadyConnected {
				return st, fmt.Errorf("flush Connect: %v", err)
			}
			continue
		}
		time.Sleep(time.Millisecond)
	}
	for !rec.idle() {
		if time.Now().After(deadline) {
			return st, fmt.Errorf("server handlers did not finish")
		}
		time.Sleep(time.Millisecond)
	}

	// Invariants.
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.bad) > 0 {
		return st, fmt.Errorf("server: %v", rec.bad)
	}
	got := map[uint64]bool{}
	var last uint64
	first := true
	for ci, seqs := range rec.conns {
		for _, s := range seqs {
			switch {
			case got[s]:
				return st, fmt.Errorf("message %d received twice", s)
			case cleared[s]:
				return st, fmt.Errorf("message %d received after Clear removed it", s)
			case s >= next:
				return st, fmt.Errorf("message %d was never sent", s)
			case !first && s <= last:
				return st, fmt.Errorf("connection %d: message %d after %d", ci, s, last)
			}
			got[s] = true
			last, first = s, false
		}
	}
	st.received = len(got)
	for _, s := range live {
		if !got[s] {
			st.lost++
		}
	}
	if st.lost > 0 && !abnormal {
		return st, fmt.Errorf("%d messages lost without any abnormal end of a session", st.lost)
	}
	if st.received+st.cleared+st.lost != st.messages {
		return st, fmt.Errorf("accounting: %+v", st)
	}
	return st, nil
}
