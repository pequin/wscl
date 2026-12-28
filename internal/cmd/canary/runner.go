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
	"maps"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pequin/wscl"
	"github.com/pequin/wscl/internal/cmd/canary/exchange"
)

const (
	minBackoff  = time.Second
	maxBackoff  = time.Minute
	slowConnect = 30 * time.Second // R8: reconnect within 30 s
	pingEvery   = 10 * time.Second
)

// stats are the counters of one exchange (testing §11.3).
type stats struct {
	Messages      int64            `json:"messages"`
	Bytes         int64            `json:"bytes"`
	Kinds         map[string]int64 `json:"kinds"`
	Sessions      int              `json:"sessions"`
	Ends          map[string]int   `json:"ends"`
	ConnectErrors map[string]int   `json:"connect_errors"`
	Watchdog      int              `json:"watchdog_aborts"`
	Problems      int              `json:"problems"`
	FirstProblems []string         `json:"first_problems,omitempty"`
	Reconnects    int              `json:"reconnects"`
	SlowReconnect int              `json:"slow_reconnects"`
	MaxReconnect  float64          `json:"max_reconnect_s"`
	Pings         int              `json:"pings"`
	Pongs         int              `json:"pongs"`
	PingRTTMax    float64          `json:"ping_rtt_max_ms"`
	PingRTTSum    float64          `json:"ping_rtt_sum_ms"`
	Uptime        float64          `json:"uptime_s"`
	Compression   string           `json:"compression"`
}

func newStats() stats {
	return stats{Kinds: map[string]int64{}, Ends: map[string]int{}, ConnectErrors: map[string]int{}}
}

// runner keeps one exchange connected (the reconnect loop of the API
// example), checks its messages and records them.
type runner struct {
	ex  exchange.Exchange
	ws  *wscl.WebSocket
	rec *recorder
	log *eventLog

	stopping    atomic.Bool
	lastInbound atomic.Int64

	mu        sync.Mutex
	sess      int
	checker   exchange.Checker
	st        stats
	pingSent  map[int]time.Time
	pingID    int
	connected time.Time
}

func newRunner(ex exchange.Exchange, rec *recorder, log *eventLog) *runner {
	r := &runner{
		ex:       ex,
		ws:       wscl.New(ex.URL()),
		rec:      rec,
		log:      log,
		st:       newStats(),
		pingSent: map[int]time.Time{},
	}
	r.ws.Listen.Text(func(msg []byte) { r.onMessage("text", msg) })
	r.ws.Listen.Binary(func(msg []byte) { r.onMessage("binary", msg) })
	return r
}

func (r *runner) onMessage(op string, msg []byte) {
	now := time.Now()
	r.lastInbound.Store(now.UnixNano())
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.rec.message(r.sess, op, now, msg); err != nil {
		r.problem("record: %v", err)
	}
	r.st.Messages++
	r.st.Bytes += int64(len(msg))
	res := r.checker.Check(msg)
	r.st.Kinds[res.Kind]++
	for _, p := range res.Problems {
		r.problem("session %d: %s", r.sess, p)
	}
	if res.PongID != 0 {
		if sent, ok := r.pingSent[res.PongID]; ok {
			delete(r.pingSent, res.PongID)
			rtt := float64(now.Sub(sent).Microseconds()) / 1000
			r.st.Pongs++
			r.st.PingRTTSum += rtt
			r.st.PingRTTMax = max(r.st.PingRTTMax, rtt)
		}
	}
}

// problem counts a violation; r.mu is held.
func (r *runner) problem(format string, args ...any) {
	r.st.Problems++
	msg := fmt.Sprintf(format, args...)
	if len(r.st.FirstProblems) < 50 {
		r.st.FirstProblems = append(r.st.FirstProblems, msg)
	}
	if r.st.Problems <= 1000 {
		r.log.event("%s: %s", r.ex.Name(), msg)
	}
}

// run is the reconnect loop.
func (r *runner) run(done chan<- struct{}) {
	defer close(done)
	backoff := minBackoff
	var ended time.Time
	for !r.stopping.Load() {
		// No callback of the previous session runs now (Wait returned),
		// so the checker can be replaced without races.
		// Binance streams right after the handshake: the session number is
		// set before Connect so that the first messages carry it.
		r.mu.Lock()
		r.checker = r.ex.NewChecker()
		r.sess = r.st.Sessions + 1
		r.mu.Unlock()
		if err := r.ws.Connect(); err != nil {
			r.mu.Lock()
			r.st.ConnectErrors[classify(err)]++
			r.mu.Unlock()
			r.log.event("%s: connect: %v", r.ex.Name(), err)
			sleepUnless(backoff, &r.stopping)
			backoff = min(2*backoff, maxBackoff)
			continue
		}
		backoff = minBackoff
		now := time.Now()
		r.lastInbound.Store(now.UnixNano())
		info := r.ws.Info()
		comp := fmt.Sprintf("%+v", info.Compression)
		r.mu.Lock()
		sess := r.sess
		r.st.Sessions++
		r.st.Compression = comp
		r.connected = now
		if !ended.IsZero() {
			d := now.Sub(ended)
			r.st.Reconnects++
			r.st.MaxReconnect = max(r.st.MaxReconnect, d.Seconds())
			if d > slowConnect {
				r.st.SlowReconnect++
			}
		}
		r.mu.Unlock()
		_ = r.rec.session(sessionRecord{Sess: sess, StartNs: now.UnixNano(), Compression: comp})
		r.log.event("%s: session %d connected, compression %s", r.ex.Name(), sess, comp)
		for _, m := range r.ex.Subscribe() {
			_ = r.ws.Send.Text(m)
		}

		err := r.ws.Wait()
		ended = time.Now()
		reason := classify(err)
		r.mu.Lock()
		r.st.Ends[reason]++
		r.st.Uptime += ended.Sub(now).Seconds()
		r.connected = time.Time{}
		r.mu.Unlock()
		_ = r.rec.session(sessionRecord{Sess: sess, StartNs: now.UnixNano(), EndNs: ended.UnixNano(), Reason: err.Error()})
		r.log.event("%s: session %d ended after %v: %v", r.ex.Name(), sess, ended.Sub(now).Round(time.Second), err)
		if reason != "closed by client" {
			sleepUnless(minBackoff, &r.stopping)
		}
	}
}

// watch aborts a silent session (a stuck session, R8) and sends the
// exchange's user-level ping.
func (r *runner) watch(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var lastPing time.Time
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		if !r.ws.IsConnected() {
			continue
		}
		last := time.Unix(0, r.lastInbound.Load())
		if time.Since(last) > r.ex.Silence() {
			r.mu.Lock()
			r.st.Watchdog++
			r.mu.Unlock()
			r.log.event("%s: silent for %v, Abort", r.ex.Name(), time.Since(last).Round(time.Second))
			_ = r.ws.Abort()
			continue
		}
		if time.Since(lastPing) >= pingEvery {
			r.mu.Lock()
			r.pingID++
			id := r.pingID
			msg := r.ex.Ping(id)
			if msg != nil {
				r.pingSent[id] = time.Now()
				r.st.Pings++
				for k, at := range r.pingSent { // forget pings lost with a session
					if time.Since(at) > time.Minute {
						delete(r.pingSent, k)
					}
				}
			}
			r.mu.Unlock()
			if msg != nil {
				_ = r.ws.Send.Text(msg)
			}
			lastPing = time.Now()
		}
	}
}

// stop closes the session cleanly and ends the loop.
func (r *runner) stop() {
	r.stopping.Store(true)
	_ = r.ws.Disconnect()
}

// snapshot returns a copy of the counters.
func (r *runner) snapshot() stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.st
	s.Kinds = clone(r.st.Kinds)
	s.Ends = clone(r.st.Ends)
	s.ConnectErrors = clone(r.st.ConnectErrors)
	s.FirstProblems = append([]string(nil), r.st.FirstProblems...)
	if !r.connected.IsZero() {
		s.Uptime += time.Since(r.connected).Seconds()
	}
	return s
}

func clone[K comparable, V any](m map[K]V) map[K]V {
	c := make(map[K]V, len(m))
	maps.Copy(c, m)
	return c
}

func sleepUnless(d time.Duration, stop *atomic.Bool) {
	for end := time.Now().Add(d); time.Now().Before(end) && !stop.Load(); {
		time.Sleep(min(100*time.Millisecond, time.Until(end)))
	}
}

// classify names the end of a session or a failed Connect. Every reason
// must be known (R8).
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
	case errors.Is(err, wscl.ErrAborted):
		return "aborted"
	}
	var ne interface{ Timeout() bool }
	if errors.As(err, &ne) {
		return "network"
	}
	return "unknown"
}
