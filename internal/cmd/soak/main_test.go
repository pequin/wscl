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
	"io"
	"math"
	"testing"
	"time"

	"github.com/pequin/wscl"
)

func TestTrend(t *testing.T) {
	ts := []float64{0, 1, 2, 3, 4}
	slope, mean, peak := trend(ts, []float64{10, 12, 14, 16, 18})
	if math.Abs(slope-2) > 1e-9 || mean != 14 || peak != 18 {
		t.Fatalf("trend = %v, %v, %v", slope, mean, peak)
	}
	if s, _, _ := trend(ts, []float64{5, 5, 5, 5, 5}); s != 0 {
		t.Fatalf("flat slope = %v", s)
	}
	if s, m, p := trend(nil, nil); s != 0 || m != 0 || p != 0 {
		t.Fatal("empty input")
	}
}

func TestHoles(t *testing.T) {
	var h holes
	t0 := time.Now().Add(-time.Hour)
	h.begin(t0)
	h.end(t0.Add(30 * time.Second))
	cases := []struct {
		at, want time.Time
	}{
		{t0.Add(-time.Minute), t0.Add(-time.Minute)},         // long before the hole
		{t0.Add(-5 * time.Second), t0.Add(30 * time.Second)}, // the hole began while reconnecting
		{t0.Add(10 * time.Second), t0.Add(30 * time.Second)}, // inside the hole
		{t0.Add(time.Minute), t0.Add(time.Minute)},           // after the hole
	}
	for _, c := range cases {
		if got := h.after(c.at); !got.Equal(c.want) {
			t.Errorf("after(%v) = %v, want %v", c.at.Sub(t0), got.Sub(t0), c.want.Sub(t0))
		}
	}
}

func TestClassify(t *testing.T) {
	for err, want := range map[error]string{
		nil:                          "nil",
		wscl.ErrClosed:               "closed by client",
		&wscl.CloseError{Code: 1001}: "closed by server 1001",
		fmt.Errorf("%w: %w", wscl.ErrConnectionLost, io.EOF): "connection lost",
		wscl.ErrProtocol:      "protocol",
		wscl.ErrTimeout:       "timeout",
		errors.New("mystery"): "unknown",
	} {
		if got := classify(err); got != want {
			t.Errorf("classify(%v) = %q, want %q", err, got, want)
		}
	}
}

func TestPayload(t *testing.T) {
	for _, size := range []int{0, 8, 300} {
		b := payload(42, size)
		if seq, ok := checkPayload(b); seq != 42 || !ok {
			t.Fatalf("size %d: %d, %v", size, seq, ok)
		}
		if len(b) > 8 {
			b[len(b)-1]++
			if _, ok := checkPayload(b); ok {
				t.Fatal("corruption not detected")
			}
		}
	}
	if _, ok := checkPayload([]byte{1}); ok {
		t.Fatal("short payload accepted")
	}
}
