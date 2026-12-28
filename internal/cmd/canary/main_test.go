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
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pequin/wscl"
	"github.com/pequin/wscl/internal/cmd/canary/exchange"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/wstest"
)

// readRecords reads every records file of dir, gzipped or not.
func readRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(dir, "records", "*"))
	var res []map[string]any
	for _, name := range files {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		var r io.Reader = f
		if strings.HasSuffix(name, ".gz") {
			zr, err := gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			r = zr
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			var m map[string]any
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			res = append(res, m)
		}
		f.Close()
	}
	return res
}

func TestRecorderRotation(t *testing.T) {
	dir := t.TempDir()
	rec, err := newRecorder(dir, "pc", "binance", "main", 0, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 21, 10, 59, 0, 0, time.UTC)
	_ = rec.session(sessionRecord{Sess: 1, StartNs: t0.UnixNano()})
	for i := range 3 {
		if err := rec.message(1, "text", t0.Add(time.Duration(i)*time.Minute), []byte(fmt.Sprintf("msg %d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "records", "*"))
	if len(files) != 2 || !strings.HasSuffix(files[0], "T10.jsonl.gz") || !strings.HasSuffix(files[1], "T11.jsonl.gz") {
		t.Fatalf("records files: %v", files)
	}
	recs := readRecords(t, dir)
	if len(recs) != 4 || recs[0]["type"] != "session" || recs[1]["sha256"] == "" || recs[3]["size"].(float64) != 5 {
		t.Fatalf("records: %v", recs)
	}
	// The raw payload is where raw_ref points.
	ref := recs[2]["raw_ref"].(string)
	i := strings.LastIndexByte(ref, ':')
	var off int64
	fmt.Sscan(ref[i+1:], &off)
	raw, err := os.ReadFile(filepath.Join(dir, ref[:i]))
	if err != nil || string(raw[off:off+5]) != "msg 1" {
		t.Fatalf("raw_ref %s: %q, %v", ref, raw, err)
	}
}

func TestRecorderRingPrune(t *testing.T) {
	dir := t.TempDir()
	rec, _ := newRecorder(dir, "pc", "kraken", "main", 0, 30*time.Minute)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	for m := 0; m <= 60; m += 10 {
		_ = rec.message(1, "text", t0.Add(time.Duration(m)*time.Minute), []byte("x"))
	}
	_ = rec.close()
	files, _ := filepath.Glob(filepath.Join(dir, "ring", "*.bin"))
	if len(files) != 4 { // 10:30 … 11:00 cover the last 30 minutes
		t.Fatalf("ring files: %v", files)
	}
}

func TestRecorderMutations(t *testing.T) {
	dir := t.TempDir()
	rec, _ := newRecorder(dir, "pc", "coinbase", "mutant", 1, 30*time.Minute)
	at := time.Now()
	const n = 400
	for i := range n {
		_ = rec.message(1, "text", at, []byte(fmt.Sprint(i)))
	}
	_ = rec.close()
	m := rec.mutations()
	total := 0
	for _, k := range []string{"drop", "duplicate", "swap", "corrupt"} {
		if m[k] == 0 {
			t.Errorf("no %s mutation in %d records", k, n)
		}
		total += m[k]
	}
	if got := len(readRecords(t, dir)); got != n-m["drop"]+m["duplicate"] {
		t.Fatalf("%d records, mutations %v", got, m)
	}
	if total == 0 {
		t.Fatal("no mutations")
	}
}

func TestGzipKeepsExisting(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "a.jsonl")
	for i := range 2 {
		_ = os.WriteFile(name, []byte(fmt.Sprint(i)), 0o644)
		if err := gzipFile(name); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 2 {
		t.Fatalf("files: %v", files)
	}
}

func TestClassify(t *testing.T) {
	for err, want := range map[error]string{
		wscl.ErrClosed:                        "closed by client",
		&wscl.CloseError{Code: 1008}:          "closed by server 1008",
		&wscl.HandshakeError{StatusCode: 429}: "handshake 429",
		wscl.ErrTimeout:                       "timeout",
		wscl.ErrAborted:                       "aborted",
		errors.New("?"):                       "unknown",
	} {
		if got := classify(err); got != want {
			t.Errorf("classify(%v) = %q", err, got)
		}
	}
}

// fake is an exchange served by a local test server: it answers pings and
// streams numbered trades.
type fake struct {
	url     string
	silence time.Duration
}

func (f fake) Name() string           { return "fake" }
func (f fake) URL() string            { return f.url }
func (f fake) Subscribe() [][]byte    { return [][]byte{[]byte(`{"method":"subscribe"}`)} }
func (f fake) Silence() time.Duration { return f.silence }
func (f fake) Ping(id int) []byte     { return []byte(fmt.Sprintf(`{"method":"ping","req_id":%d}`, id)) }
func (f fake) NewChecker() exchange.Checker {
	return exchange.Kraken{PricePrecision: 1, QtyPrecision: 8}.NewChecker()
}

func TestRunner(t *testing.T) {
	var conns atomic.Int32
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		n := conns.Add(1)
		m, err := c.ReadMessage()
		if err != nil || !strings.Contains(string(m.Payload), "subscribe") {
			return
		}
		// The only reader of c from here on: it answers app pings until
		// the connection ends.
		read := make(chan struct{})
		go func() {
			defer close(read)
			for {
				m, err := c.ReadMessage()
				if err != nil {
					return
				}
				var p struct {
					ReqID int `json:"req_id"`
				}
				if json.Unmarshal(m.Payload, &p) == nil && p.ReqID != 0 {
					_ = c.WriteMessage(frame.Text, []byte(fmt.Sprintf(`{"method":"pong","req_id":%d}`, p.ReqID)), false)
				}
			}
		}()
		for id := 1; id <= 5; id++ {
			_ = c.WriteMessage(frame.Text, []byte(fmt.Sprintf(`{"channel":"trade","type":"update","data":[{"trade_id":%d}]}`, id)), false)
		}
		if n == 1 {
			// Skip a trade, then go silent: the watchdog aborts.
			_ = c.WriteMessage(frame.Text, []byte(`{"channel":"trade","type":"update","data":[{"trade_id":9}]}`), false)
			time.Sleep(5 * time.Second)
			return
		}
		<-read
	})
	dir := t.TempDir()
	rec, _ := newRecorder(dir, "pc", "fake", "main", 0, time.Hour)
	r := newRunner(fake{url: srv.URL, silence: 1500 * time.Millisecond}, rec, &eventLog{w: io.Discard})
	done := make(chan struct{})
	stop := make(chan struct{})
	go r.run(done)
	go r.watch(stop)
	deadline := time.Now().Add(20 * time.Second)
	for {
		s := r.snapshot()
		if s.Sessions >= 2 && s.Messages >= 11 && s.Pongs >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats: %+v", s)
		}
		time.Sleep(50 * time.Millisecond)
	}
	r.stop()
	<-done
	close(stop)
	_ = rec.close()
	s := r.snapshot()
	if s.Problems != 1 || s.Watchdog != 1 || s.Ends["closed by client"] != 2 || s.PingRTTMax <= 0 {
		t.Fatalf("stats: %+v", s)
	}
	var sessions, messages int
	for _, m := range readRecords(t, dir) {
		if m["type"] == "session" {
			sessions++
		} else {
			messages++
		}
	}
	if sessions != 4 || messages < 11 {
		t.Fatalf("records: %d session lines, %d messages", sessions, messages)
	}
}
