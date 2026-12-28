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

// Command soak is the local long run (testing L8, criterion R7): a test
// server, the chaos proxy with a random schedule of faults, and a client
// with the reconnect loop from the API example. It samples memory,
// goroutines, descriptors and traffic every 10 s and checks the trends,
// the recovery after every fault and the queue invariants at the end.
//
//	go run ./internal/cmd/soak                       // 25 h, the release run
//	go run ./internal/cmd/soak -duration 3m -warmup 30s -fault-min 5s -fault-max 15s -fault-len 3s
//
// The exit status is 1 if a criterion failed. Ctrl+C ends the run early
// and still checks it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pequin/wscl"
	"github.com/pequin/wscl/internal/chaos"
	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/wstest"
)

type options struct {
	duration, warmup             time.Duration
	faultMin, faultMax, faultLen time.Duration
	silence, tick, every, prof   time.Duration
	rate                         int
	out                          string
}

func main() {
	var o options
	flag.DurationVar(&o.duration, "duration", 25*time.Hour, "length of the run")
	flag.DurationVar(&o.warmup, "warmup", time.Hour, "start of the run left out of the trends")
	flag.DurationVar(&o.faultMin, "fault-min", time.Minute, "shortest pause between faults")
	flag.DurationVar(&o.faultMax, "fault-max", 5*time.Minute, "longest pause between faults")
	flag.DurationVar(&o.faultLen, "fault-len", 30*time.Second, "length of lasting faults (latency, half-open, black hole…)")
	flag.DurationVar(&o.silence, "silence", 10*time.Second, "the watchdog aborts a session silent for this long")
	flag.DurationVar(&o.tick, "tick", 20*time.Millisecond, "interval of the server's numbered messages")
	flag.DurationVar(&o.every, "sample", 10*time.Second, "metrics interval")
	flag.DurationVar(&o.prof, "profile", time.Hour, "heap profile interval")
	flag.IntVar(&o.rate, "rate", 20, "client messages per second")
	flag.StringVar(&o.out, "out", filepath.Join(os.TempDir(), "wscl-soak-"+time.Now().Format("20060102-150405")), "output directory")
	flag.Parse()

	ok, err := run(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak:", err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}

func run(o options) (bool, error) {
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return false, err
	}
	metricsFile, err := os.Create(filepath.Join(o.out, "metrics.jsonl"))
	if err != nil {
		return false, err
	}
	defer metricsFile.Close()
	eventsFile, err := os.Create(filepath.Join(o.out, "events.log"))
	if err != nil {
		return false, err
	}
	defer eventsFile.Close()

	start := time.Now()
	log := &eventLog{w: io.MultiWriter(eventsFile, os.Stdout), start: start}
	srv := &server{tick: o.tick}
	ts, err := wstest.Start(wstest.Config{Deflate: &deflate.Params{}}, srv.handle)
	if err != nil {
		return false, err
	}
	target := strings.TrimSuffix(strings.TrimPrefix(ts.URL, "ws://"), "/")
	proxy, err := chaos.New(target)
	if err != nil {
		return false, err
	}
	h := &holes{}
	c := newClient("ws://"+proxy.Addr+"/", log, o.silence, o.rate, h)
	log.event("soak: %v, output %s", o.duration, o.out)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	stop := make(chan struct{})      // watchdog, sender, sampler, profiler
	faultStop := make(chan struct{}) // the fault schedule
	var (
		wg, faultWG  sync.WaitGroup
		samples      []sample
		samplesMu    sync.Mutex
		faultCounts  = map[string]int{}
		faultCountMu sync.Mutex
	)
	loopDone := make(chan struct{})
	go c.run(loopDone)
	for _, fn := range []func(){
		func() { c.watch(stop) },
		func() { c.send(stop) },
		func() { sampler(c, srv, start, o.every, metricsFile, &samples, &samplesMu, stop) },
		func() { profiler(o.out, o.prof, log, stop) },
	} {
		wg.Go(fn)
	}
	faultWG.Go(func() {
		schedule(proxy, o.faultMin, o.faultMax, o.faultLen, h, log, faultCounts, &faultCountMu, faultStop)
	})

	select {
	case <-time.After(o.duration):
	case <-ctx.Done():
		log.event("interrupted")
	}
	elapsed := time.Since(start)

	// End the faults and let the client recover.
	close(faultStop)
	faultWG.Wait()
	proxy.SetConfig(chaos.Config{})
	proxy.Unfreeze(chaos.Up)
	proxy.Unfreeze(chaos.Down)
	proxy.BlackHole(false)
	log.event("faults stopped; flushing")
	flushErr := flush(c, loopDone, log)

	for deadline := time.Now().Add(time.Minute); !srv.idle() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	srv.checkOrder()
	close(stop)
	wg.Wait()
	proxy.Close()
	ts.Close()

	rep := analyze(o, elapsed, c, srv, samples, faultCounts, flushErr)
	if err := os.WriteFile(filepath.Join(o.out, "report.txt"), []byte(rep.text()), 0o644); err != nil {
		return false, err
	}
	fmt.Print(rep.text())
	return rep.ok(), nil
}

// flush sends everything still queued and closes the last session
// cleanly, so that the server has read all that was sent.
func flush(c *client, loopDone <-chan struct{}, log *eventLog) error {
	c.flushing.Store(true)
	ready := func() bool { n, _ := c.ws.Send.Pending(); return n == 0 && c.ws.IsConnected() }
	deadline := time.Now().Add(2 * time.Minute)
	for !ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c.stopping.Store(true)
	err := c.ws.Disconnect()
	<-loopDone
	for try := 0; err != nil && try < 10; try++ {
		log.event("flush: Disconnect = %v, retrying", err)
		if !c.ws.IsConnected() {
			if e := c.ws.Connect(); e != nil && !errors.Is(e, wscl.ErrAlreadyConnected) {
				time.Sleep(time.Second)
				continue
			}
		}
		for !ready() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		err = c.ws.Disconnect()
	}
	return err
}

// profiler writes a heap profile every interval.
func profiler(dir string, every time.Duration, log *eventLog, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for i := 1; ; i++ {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		runtime.GC()
		f, err := os.Create(filepath.Join(dir, fmt.Sprintf("heap-%03d.pprof", i)))
		if err != nil {
			log.event("profile: %v", err)
			continue
		}
		_ = pprof.WriteHeapProfile(f)
		f.Close()
	}
}

// report is the verdict of the run.
type report struct {
	lines  []string
	failed []string
}

func (r *report) add(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func (r *report) check(pass bool, format string, args ...any) {
	mark := "ok  "
	if !pass {
		mark = "FAIL"
		r.failed = append(r.failed, fmt.Sprintf(format, args...))
	}
	r.lines = append(r.lines, mark+"  "+fmt.Sprintf(format, args...))
}

func (r *report) ok() bool { return len(r.failed) == 0 }

func (r *report) text() string {
	verdict := "PASSED"
	if !r.ok() {
		verdict = fmt.Sprintf("FAILED (%d)", len(r.failed))
	}
	return strings.Join(r.lines, "\n") + "\n\nR7: " + verdict + "\n"
}

func analyze(o options, elapsed time.Duration, c *client, srv *server, samples []sample, faults map[string]int, flushErr error) *report {
	r := &report{}
	r.add("run: %v (planned %v), output %s", elapsed.Round(time.Second), o.duration, o.out)

	total := 0
	var names []string
	for name, n := range faults {
		total += n
		names = append(names, fmt.Sprintf("%s %d", name, n))
	}
	slices.Sort(names)
	r.add("faults: %d (%s)", total, strings.Join(names, ", "))
	if o.duration >= 25*time.Hour {
		r.check(total >= 500, "at least 500 faults in a 25 h run: %d", total)
	}

	c.mu.Lock()
	var reasons []string
	for k, v := range c.reasons {
		reasons = append(reasons, fmt.Sprintf("%s %d", k, v))
	}
	slices.Sort(reasons)
	r.add("sessions: %d, ends: %s", c.sessions, strings.Join(reasons, ", "))
	r.add("connect errors: %v", c.connectErrs)
	r.add("watchdog aborts: %d, server pings seen: %d", c.watchdog.Load(), c.pings.Load())
	r.check(c.reasons["unknown"] == 0, "every session end has a known reason %v", c.unknown)
	r.check(c.reasons["protocol"]+c.reasons["invalid utf-8"] == 0, "no protocol or UTF-8 errors (the proxy never corrupts bytes)")
	r.check(c.slowCount == 0, "every reconnect within %v (slowest %v, over the limit %d)", maxBackoff+10*time.Second, c.slowest.Round(time.Millisecond), c.slowCount)
	r.check(c.gaps == 0, "ticks without gaps within a session: %d gaps %v", c.gaps, c.gapErrors)
	c.mu.Unlock()

	r.check(flushErr == nil, "final Disconnect is clean: %v", flushErr)
	pending, _ := c.ws.Send.Pending()
	srv.mu.Lock()
	received, violations, errs := srv.received, srv.nerrors, srv.errors
	srv.mu.Unlock()
	sent := c.accepted.Load()
	lost := sent - received - int64(pending)
	r.add("messages: sent %d, received %d, pending %d, queue full %d, lost in flight %d (%.3f%%)",
		sent, received, pending, c.full.Load(), lost, 100*float64(lost)/float64(max(sent, 1)))
	r.check(violations == 0, "server: no duplicates, reordering or corruption: %d %v", violations, errs)
	r.check(lost >= 0, "received never exceeds sent")
	r.check(pending == 0, "the queue is empty after the flush")

	// Trends after the warm-up (R7).
	var t, heap, gor, fds []float64
	for _, s := range samples {
		if s.T < o.warmup.Seconds() {
			continue
		}
		t = append(t, s.T)
		heap = append(heap, float64(s.HeapInuse))
		gor = append(gor, float64(s.Goroutines))
		fds = append(fds, float64(s.FDs))
	}
	if len(t) < 2 {
		r.add("trends: not enough samples after the warm-up")
		return r
	}
	span := time.Duration((t[len(t)-1] - t[0]) * float64(time.Second))
	enforce := span >= time.Hour
	day := (24 * time.Hour).Seconds()
	hs, hm, hp := trend(t, heap)
	gs, _, gp := trend(t, gor)
	fs, _, fp := trend(t, fds)
	gmin, fmin := slices.Min(gor), slices.Min(fds)
	trendCheck := func(pass bool, format string, args ...any) {
		if enforce {
			r.check(pass, format, args...)
		} else {
			r.add("info  "+format+" (not enforced: %v of samples after the warm-up is under 1 h)", append(args, span.Round(time.Second))...)
		}
	}
	trendCheck(hs*day/hm < 0.05, "heap trend %+.2f%% per 24 h (limit 5%%), mean %.1f MiB", 100*hs*day/hm, hm/(1<<20))
	trendCheck(hp < 2*hm, "heap peak %.1f MiB under 2× mean", hp/(1<<20))
	trendCheck(gs*day < 1, "goroutine trend %+.2f per 24 h (limit 1)", gs*day)
	// The process also runs the server and the proxy: each connection adds
	// their goroutines, so the bound on the peak is wider than R7's +3.
	trendCheck(gp <= gmin+16, "goroutines peak %.0f, base %.0f", gp, gmin)
	if fmin >= 0 {
		trendCheck(fs*day < 1, "descriptor trend %+.2f per 24 h (limit 1)", fs*day)
		trendCheck(fp <= fmin+16, "descriptors peak %.0f, base %.0f", fp, fmin)
	}
	return r
}
