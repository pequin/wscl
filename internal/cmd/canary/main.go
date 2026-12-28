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

// Command canary keeps wscl connected to live exchanges (testing L9,
// criterion R8): Binance, Coinbase and Kraken, public market data only.
// It checks the continuity of every stream within a session, aborts
// silent sessions, and writes the records the oracle's comparator reads
// (oracle §3): ~/wscl-run/records/*.jsonl(.gz), the raw payload ring in
// ~/wscl-run/ring/, metrics every 10 s and a summary every hour in
// ~/wscl-run/reports/.
//
//	go run ./internal/cmd/canary                              // inst=main, until Ctrl+C
//	go run ./internal/cmd/canary -inst mutant -mutate 1e-5    // the oracle check (§6)
//	go run ./internal/cmd/canary -duration 15m                // phase A, smoke
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pequin/wscl/internal/cmd/canary/exchange"
)

func main() {
	home, _ := os.UserHomeDir()
	host, _ := os.Hostname()
	if i := strings.IndexByte(host, '.'); i > 0 {
		host = host[:i]
	}
	var (
		names    = flag.String("exchanges", "binance,coinbase,kraken", "exchanges to connect to")
		inst     = flag.String("inst", "main", "instance name in the records: main or mutant")
		mutate   = flag.Float64("mutate", 0, "probability of a mutated record (the oracle check uses 1e-5)")
		out      = flag.String("out", filepath.Join(home, "wscl-run"), "run directory")
		hostName = flag.String("host", host, "host name in the records")
		duration = flag.Duration("duration", 0, "stop after this long; 0: until a signal")
		ring     = flag.Duration("ring", 2*time.Hour, "how long raw payloads are kept")
		every    = flag.Duration("sample", 10*time.Second, "metrics interval")
		summary  = flag.Duration("summary", time.Hour, "summary report interval")
		cfg      exchange.Config
	)
	flag.BoolVar(&cfg.Books, "books", false, "also subscribe to order books (Binance depth, Kraken book); default: trades only")
	flag.BoolVar(&cfg.CoinbaseLevel2, "coinbase-level2", false, "also subscribe to Coinbase level2_batch (may require authentication)")
	flag.IntVar(&cfg.KrakenPricePrecision, "kraken-price-precision", 1, "price precision of BTC/USD for the Kraken book checksum")
	flag.IntVar(&cfg.KrakenQtyPrecision, "kraken-qty-precision", 8, "quantity precision of BTC/USD for the Kraken book checksum")
	flag.Parse()

	exs, err := exchange.ByName(strings.Split(*names, ","), cfg)
	if err != nil {
		fail(err)
	}
	for _, d := range []string{"reports"} {
		if err := os.MkdirAll(filepath.Join(*out, d), 0o755); err != nil {
			fail(err)
		}
	}
	events, err := os.OpenFile(filepath.Join(*out, "reports", "canary-"+*inst+"-events.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fail(err)
	}
	defer events.Close()
	metrics, err := os.OpenFile(filepath.Join(*out, "reports", "canary-"+*inst+"-metrics.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fail(err)
	}
	defer metrics.Close()

	start := time.Now()
	log := &eventLog{w: io.MultiWriter(events, os.Stdout), start: start}
	log.event("canary %s on %s: %s, output %s", *inst, *hostName, *names, *out)

	var runners []*runner
	var recorders []*recorder
	for _, ex := range exs {
		rec, err := newRecorder(*out, *hostName, ex.Name(), *inst, *mutate, *ring)
		if err != nil {
			fail(err)
		}
		recorders = append(recorders, rec)
		runners = append(runners, newRunner(ex, rec, log))
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *duration > 0 {
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var loops []chan struct{}
	for _, r := range runners {
		done := make(chan struct{})
		loops = append(loops, done)
		go r.run(done)
		wg.Go(func() { r.watch(stop) })
	}
	wg.Go(func() {
		report(runners, recorders, *out, *inst, start, *every, *summary, metrics, stop)
	})

	<-ctx.Done()
	log.event("stopping")
	for _, r := range runners {
		r.stop()
	}
	for _, done := range loops {
		<-done
	}
	close(stop)
	wg.Wait()
	writeSummary(runners, recorders, *out, *inst, start, true)
	for _, rec := range recorders {
		if err := rec.close(); err != nil {
			log.event("close records: %v", err)
		}
	}
	log.event("stopped")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "canary:", err)
	os.Exit(1)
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
	fmt.Fprintf(l.w, "%s  %s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), fmt.Sprintf(format, args...))
}

// metricsLine is one line of the metrics file.
type metricsLine struct {
	Time       string          `json:"time"`
	Uptime     float64         `json:"uptime_s"`
	HeapInuse  uint64          `json:"heap_inuse"`
	Goroutines int             `json:"goroutines"`
	FDs        int             `json:"fds"`
	Exchanges  map[string]exMx `json:"exchanges"`
}

type exMx struct {
	Connected bool  `json:"connected"`
	Pending   int   `json:"pending"`
	Messages  int64 `json:"messages"`
	Bytes     int64 `json:"bytes"`
	Sessions  int   `json:"sessions"`
	Problems  int   `json:"problems"`
}

func openFDs() int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(fds)
}

// report writes metrics every interval, flushes the records and writes a
// summary every summary interval.
func report(runners []*runner, recs []*recorder, out, inst string, start time.Time, every, summary time.Duration, w io.Writer, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	flush := time.NewTicker(time.Second)
	defer flush.Stop()
	nextSummary := time.Now().Add(summary)
	enc := json.NewEncoder(w)
	for {
		select {
		case <-stop:
			return
		case <-flush.C:
			for _, rec := range recs {
				_ = rec.flush()
			}
			continue
		case <-t.C:
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		line := metricsLine{
			Time:       time.Now().UTC().Format(time.RFC3339),
			Uptime:     time.Since(start).Seconds(),
			HeapInuse:  m.HeapInuse,
			Goroutines: runtime.NumGoroutine(),
			FDs:        openFDs(),
			Exchanges:  map[string]exMx{},
		}
		for _, r := range runners {
			s := r.snapshot()
			n, _ := r.ws.Send.Pending()
			line.Exchanges[r.ex.Name()] = exMx{
				Connected: r.ws.IsConnected(), Pending: n, Messages: s.Messages,
				Bytes: s.Bytes, Sessions: s.Sessions, Problems: s.Problems,
			}
		}
		_ = enc.Encode(line)
		if time.Now().After(nextSummary) {
			nextSummary = nextSummary.Add(summary)
			writeSummary(runners, recs, out, inst, start, false)
		}
	}
}

// writeSummary writes the counters so far as JSON into reports/.
func writeSummary(runners []*runner, recs []*recorder, out, inst string, start time.Time, final bool) {
	sum := map[string]any{
		"inst":    inst,
		"start":   start.UTC().Format(time.RFC3339),
		"time":    time.Now().UTC().Format(time.RFC3339),
		"elapsed": time.Since(start).Round(time.Second).String(),
		"final":   final,
	}
	ex := map[string]any{}
	for i, r := range runners {
		s := r.snapshot()
		ex[r.ex.Name()] = map[string]any{"stats": s, "mutations": recs[i].mutations()}
	}
	sum["exchanges"] = ex
	data, _ := json.MarshalIndent(sum, "", "  ")
	name := fmt.Sprintf("canary-%s-%s.json", inst, time.Now().UTC().Format("20060102T1504"))
	if final {
		name = fmt.Sprintf("canary-%s-final-%s.json", inst, time.Now().UTC().Format("20060102T1504"))
	}
	_ = os.WriteFile(filepath.Join(out, "reports", name), append(data, '\n'), 0o644)
}
