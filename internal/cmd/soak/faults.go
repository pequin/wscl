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
	"math/rand/v2"
	"sync"
	"time"

	"github.com/pequin/wscl/internal/chaos"
)

// holes records the black-hole periods, so that a reconnect is timed from
// the end of the hole rather than from the end of the session.
type holes struct {
	mu   sync.Mutex
	ends []time.Time // end of each hole; zero while it lasts
	from []time.Time
}

func (h *holes) begin(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.from = append(h.from, t)
	h.ends = append(h.ends, time.Time{})
}

func (h *holes) end(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ends[len(h.ends)-1] = t
}

// after returns t, or the end of the hole that covers t or begins after it
// (the client may still be failing to reconnect when a hole starts).
func (h *holes) after(t time.Time) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	res := t
	for i, from := range h.from {
		end := h.ends[i]
		if end.IsZero() {
			end = time.Now()
		}
		if end.After(res) && (from.Before(res) || from.Sub(res) < maxBackoff+10*time.Second) {
			res = end
		}
	}
	return res
}

// fault is one kind of network failure (testing §7).
type fault struct {
	name string
	run  func(p *chaos.Proxy, rng *rand.Rand, length time.Duration, h *holes, stop <-chan struct{})
}

// sleep waits for d or stop.
func sleep(d time.Duration, stop <-chan struct{}) {
	select {
	case <-time.After(d):
	case <-stop:
	}
}

var faults = []fault{
	{"latency", func(p *chaos.Proxy, _ *rand.Rand, d time.Duration, _ *holes, stop <-chan struct{}) {
		p.SetConfig(chaos.Config{Delay: 50 * time.Millisecond, Jitter: 50 * time.Millisecond})
		sleep(d, stop)
		p.SetConfig(chaos.Config{})
	}},
	{"bandwidth", func(p *chaos.Proxy, _ *rand.Rand, d time.Duration, _ *holes, stop <-chan struct{}) {
		p.SetConfig(chaos.Config{Bandwidth: 32 << 10, Chunk: 1024})
		sleep(d, stop)
		p.SetConfig(chaos.Config{})
	}},
	{"fragmentation", func(p *chaos.Proxy, rng *rand.Rand, d time.Duration, _ *holes, stop <-chan struct{}) {
		p.SetConfig(chaos.Config{Chunk: 1 + rng.IntN(16), Random: true})
		sleep(d, stop)
		p.SetConfig(chaos.Config{})
	}},
	{"half-open", func(p *chaos.Proxy, _ *rand.Rand, d time.Duration, _ *holes, stop <-chan struct{}) {
		p.Freeze(chaos.Up)
		p.Freeze(chaos.Down)
		sleep(d, stop)
		p.Unfreeze(chaos.Up)
		p.Unfreeze(chaos.Down)
	}},
	{"server stops reading", func(p *chaos.Proxy, _ *rand.Rand, d time.Duration, _ *holes, stop <-chan struct{}) {
		p.Freeze(chaos.Up)
		sleep(d, stop)
		p.Unfreeze(chaos.Up)
	}},
	{"FIN mid-stream", func(p *chaos.Proxy, rng *rand.Rand, _ time.Duration, _ *holes, _ <-chan struct{}) {
		p.CutAfter(chaos.Dir(rng.IntN(2)), int64(rng.IntN(64<<10)), chaos.FIN)
	}},
	{"RST", func(p *chaos.Proxy, _ *rand.Rand, _ time.Duration, _ *holes, _ <-chan struct{}) {
		p.Cut(chaos.RST)
	}},
	{"black hole", func(p *chaos.Proxy, _ *rand.Rand, d time.Duration, h *holes, stop <-chan struct{}) {
		h.begin(time.Now())
		p.BlackHole(true)
		p.Cut(chaos.RST)
		sleep(d, stop)
		p.BlackHole(false)
		h.end(time.Now())
	}},
}

// schedule injects a random fault every [every, every2] until stop.
func schedule(p *chaos.Proxy, every, every2, length time.Duration, h *holes, log *eventLog, counts map[string]int, mu *sync.Mutex, stop <-chan struct{}) {
	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	for {
		wait := every
		if every2 > every {
			wait += rand.N(every2 - every)
		}
		select {
		case <-stop:
			return
		case <-time.After(wait):
		}
		f := faults[rng.IntN(len(faults))]
		log.event("fault: %s", f.name)
		mu.Lock()
		counts[f.name]++
		mu.Unlock()
		f.run(p, rng, length, h, stop)
		log.event("fault over: %s", f.name)
	}
}
