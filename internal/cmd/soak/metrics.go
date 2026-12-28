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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// sample is one line of metrics.jsonl.
type sample struct {
	T            float64 `json:"t"` // seconds since the start
	HeapInuse    uint64  `json:"heap_inuse"`
	HeapObjects  uint64  `json:"heap_objects"`
	NumGC        uint32  `json:"num_gc"`
	PauseTotalNs uint64  `json:"pause_total_ns"`
	Goroutines   int     `json:"goroutines"`
	FDs          int     `json:"fds"`
	Pending      int     `json:"pending"`
	PendingBytes int64   `json:"pending_bytes"`
	Sent         int64   `json:"sent"`     // messages Send accepted
	Received     int64   `json:"received"` // client messages the server received
	Ticks        int64   `json:"ticks"`    // server messages the client received
	Sessions     int     `json:"sessions"`
	Connected    bool    `json:"connected"`
}

func openFDs() int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(fds)
}

// eventLog writes timestamped lines.
type eventLog struct {
	mu    sync.Mutex
	w     io.Writer
	start time.Time
}

func (l *eventLog) event(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, "%10.1f  %s\n", time.Since(l.start).Seconds(), fmt.Sprintf(format, args...))
}

// sampler collects a sample every interval.
func sampler(c *client, srv *server, start time.Time, every time.Duration, w io.Writer, out *[]sample, mu *sync.Mutex, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	enc := json.NewEncoder(w)
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		n, b := c.ws.Send.Pending()
		srv.mu.Lock()
		received := srv.received
		srv.mu.Unlock()
		c.mu.Lock()
		sessions := c.sessions
		c.mu.Unlock()
		s := sample{
			T:            time.Since(start).Seconds(),
			HeapInuse:    m.HeapInuse,
			HeapObjects:  m.HeapObjects,
			NumGC:        m.NumGC,
			PauseTotalNs: m.PauseTotalNs,
			Goroutines:   runtime.NumGoroutine(),
			FDs:          openFDs(),
			Pending:      n,
			PendingBytes: b,
			Sent:         c.accepted.Load(),
			Received:     received,
			Ticks:        c.downMsgs.Load(),
			Sessions:     sessions,
			Connected:    c.ws.IsConnected(),
		}
		_ = enc.Encode(s)
		mu.Lock()
		*out = append(*out, s)
		mu.Unlock()
	}
}

// trend fits y = a + b·t by least squares and returns the slope b per
// second, the mean and the maximum of y.
func trend(t, y []float64) (slope, mean, peak float64) {
	n := float64(len(t))
	if n < 2 {
		return 0, 0, 0
	}
	var st, sy, stt, sty float64
	peak = y[0]
	for i := range t {
		st += t[i]
		sy += y[i]
		stt += t[i] * t[i]
		sty += t[i] * y[i]
		peak = max(peak, y[i])
	}
	mean = sy / n
	d := n*stt - st*st
	if d == 0 {
		return 0, mean, peak
	}
	return (n*sty - st*sy) / d, mean, peak
}
