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
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pequin/wscl"
)

const (
	minBackoff = 100 * time.Millisecond
	maxBackoff = 5 * time.Second
)

// client is the user program of the soak: the reconnect loop from the API
// example, a silence watchdog (D2: liveness is the user's job) and a
// steady stream of numbered messages.
type client struct {
	ws      *wscl.WebSocket
	log     *eventLog
	silence time.Duration
	rate    int
	holes   *holes

	lastInbound atomic.Int64 // unix nanoseconds
	accepted    atomic.Int64 // messages Send accepted
	full        atomic.Int64 // ErrSendQueueFull
	downMsgs    atomic.Int64
	pings       atomic.Int64
	watchdog    atomic.Int64 // Aborts by the watchdog
	flushing    atomic.Bool  // stop sending, keep connecting
	stopping    atomic.Bool  // leave the loop after the session

	mu          sync.Mutex
	next        uint64 // expected tick in the current session
	gaps        int
	gapErrors   []string
	sessions    int
	reasons     map[string]int
	unknown     []string
	connectErrs map[string]int
	slowest     time.Duration // the longest reconnect outside a black hole
	slowCount   int           // reconnects over maxBackoff + 10 s
}

func newClient(url string, log *eventLog, silence time.Duration, rate int, h *holes) *client {
	c := &client{
		ws:          wscl.New(url),
		log:         log,
		silence:     silence,
		rate:        rate,
		holes:       h,
		reasons:     map[string]int{},
		connectErrs: map[string]int{},
	}
	c.ws.Listen.Text(c.onTick)
	c.ws.Listen.Ping(func([]byte) { c.pings.Add(1) })
	return c
}

// onTick checks that ticks of one session come without gaps.
func (c *client) onTick(msg []byte) {
	c.lastInbound.Store(time.Now().UnixNano())
	c.downMsgs.Add(1)
	var seq uint64
	_, err := fmt.Sscanf(string(msg), "tick %d", &seq)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || seq != c.next {
		c.gaps++
		if len(c.gapErrors) < 20 {
			c.gapErrors = append(c.gapErrors, fmt.Sprintf("session %d: got %q, want tick %d", c.sessions, msg, c.next))
		}
	}
	c.next = seq + 1
}

// run is the reconnect loop.
func (c *client) run(done chan<- struct{}) {
	defer close(done)
	backoff := minBackoff
	var ended time.Time // when the last session ended
	for !c.stopping.Load() {
		if err := c.ws.Connect(); err != nil {
			c.mu.Lock()
			c.connectErrs[classify(err)]++
			c.mu.Unlock()
			time.Sleep(backoff)
			backoff = min(2*backoff, maxBackoff)
			continue
		}
		if c.stopping.Load() {
			return // the flush closes this session
		}
		now := time.Now()
		c.lastInbound.Store(now.UnixNano())
		if !ended.IsZero() {
			c.recordReconnect(ended, now)
		}
		backoff = minBackoff
		c.mu.Lock()
		c.sessions++
		c.next = 0
		c.mu.Unlock()

		err := c.ws.Wait()
		ended = time.Now()
		reason := classify(err)
		c.mu.Lock()
		c.reasons[reason]++
		if reason == "unknown" && len(c.unknown) < 20 {
			c.unknown = append(c.unknown, err.Error())
		}
		c.mu.Unlock()
		c.log.event("session %d ended: %v", c.sessions, err)
	}
}

// recordReconnect checks recovery (R7): a new session within the maximum
// backoff plus 10 s, not counting time in a black hole.
func (c *client) recordReconnect(ended, now time.Time) {
	d := now.Sub(c.holes.after(ended))
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > c.slowest {
		c.slowest = d
	}
	if d > maxBackoff+10*time.Second {
		c.slowCount++
		c.log.event("slow reconnect: %v", d)
	}
}

// classify names the end of a session. Every reason must be known (R8).
func classify(err error) string {
	var ce *wscl.CloseError
	var he *wscl.HandshakeError
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, wscl.ErrClosed):
		return "closed by client"
	case errors.As(err, &ce):
		return "closed by server " + strconv.Itoa(int(ce.Code))
	case errors.As(err, &he):
		return "handshake " + strconv.Itoa(he.StatusCode)
	case errors.Is(err, wscl.ErrTimeout):
		return "timeout"
	case errors.Is(err, wscl.ErrConnectionLost):
		return "connection lost"
	case errors.Is(err, wscl.ErrProtocol):
		return "protocol"
	case errors.Is(err, wscl.ErrInvalidUTF8):
		return "invalid utf-8"
	case errors.Is(err, wscl.ErrAborted), errors.Is(err, wscl.ErrAlreadyConnected):
		return "aborted"
	}
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return "network"
	}
	return "unknown"
}

// watch aborts a session that has been silent for too long.
func (c *client) watch(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		last := time.Unix(0, c.lastInbound.Load())
		if c.ws.IsConnected() && time.Since(last) > c.silence {
			c.watchdog.Add(1)
			c.log.event("watchdog: silent for %v, Abort", time.Since(last).Round(time.Second))
			_ = c.ws.Abort()
		}
	}
}

// send queues numbered messages at the configured rate.
func (c *client) send(stop <-chan struct{}) {
	t := time.NewTicker(time.Second / time.Duration(c.rate))
	defer t.Stop()
	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	var seq uint64
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if c.flushing.Load() {
			continue
		}
		size := 8 + rng.IntN(200)
		switch r := rng.IntN(100); {
		case r == 0:
			size = rng.IntN(256 << 10)
		case r < 30:
			size = rng.IntN(16 << 10)
		}
		switch err := c.ws.Send.Binary(payload(seq, size)); err {
		case nil:
			seq++
			c.accepted.Add(1)
		case wscl.ErrSendQueueFull:
			c.full.Add(1)
		}
	}
}
