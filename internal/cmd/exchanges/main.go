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

// Command exchanges checks the client against the public endpoints of many
// exchanges. Each has its own server software, proxy in front of it, answer
// to permessage-deflate, heartbeat and way of closing, and a client that is
// meant for all of them must be tried on all of them.
//
// Every exchange gets two sessions, one after the other. In the first one
// the subscription is sent as it is. In the second it is padded with spaces
// until it is long enough to be compressed, and it must work as well. Both
// send a Ping and the exchange's own heartbeat, and end with Disconnect.
//
//	go run ./internal/cmd/exchanges -for 20s
//	go run ./internal/cmd/exchanges -only okx,bybit-spot -v
//
// The exit code is 1 if a session broke or brought no data. That may be the
// exchange's doing: the table tells what happened.
package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/pequin/wscl"
)

// padded is the length of the long subscription; it is above the size from
// which the client compresses.
const padded = 700

// beatEvery is how often a heartbeat goes out. The exchanges that ask for one
// give between 18 and 60 seconds.
const beatEvery = 15 * time.Second

// report is what happened in one session.
type report struct {
	connect         time.Duration
	connectErr      error
	info            wscl.Info
	texts, binaries int
	bytes           int64
	largest         int
	first           time.Duration // from the subscription to market data
	data            int           // messages with market data
	pings           int           // Pings of the server
	pong            time.Duration // round trip of our Ping, 0 if not answered
	beat            bool          // the exchange answered its own heartbeat
	sample          []string
	early           error // the session ended before we closed it
	ended           time.Time
	disconnect      error
	disconnectIn    time.Duration
	waited          error
	linked, broken  int // messages that continue the one before, and that do not
	breaks          []string
}

func main() {
	var (
		length  = flag.Duration("for", 20*time.Second, "length of a session")
		only    = flag.String("only", "", "comma-separated names; all without it")
		except  = flag.String("except", "", "comma-separated names to leave out")
		network = flag.String("network", "tcp", "tcp, tcp4 or tcp6")
		verbose = flag.Bool("v", false, "print the first messages of every session")
	)
	flag.Parse()

	var chosen []exchange
	for _, e := range exchanges {
		if (*only == "" || slices.Contains(strings.Split(*only, ","), e.name)) &&
			!slices.Contains(strings.Split(*except, ","), e.name) {
			chosen = append(chosen, e)
		}
	}
	reports := make([][2]report, len(chosen))
	var wg sync.WaitGroup
	for i, e := range chosen {
		wg.Go(func() {
			for j, sub := range []string{e.sub, pad(e.sub, e.limit)} {
				reports[i][j] = run(e, sub, *length, *network)
			}
		})
	}
	wg.Wait()

	failed := false
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "exchange\tsub\tresult\tconnect\tdeflate\ttext\tbinary\tdata\tlinked\tbroken\tfirst\tlargest\tserver pings\tpong\theartbeat\tdisconnect")
	for i, e := range chosen {
		for j, r := range reports[i] {
			result, ok := verdict(r)
			failed = failed || !ok
			beat := "-"
			if e.ping != "" {
				beat = yes(r.beat)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\t%d\t%d\t%s\t%s\t%s in %s\n",
				e.name, []string{"short", "long"}[j], result, ms(r.connect), extension(r.info),
				r.texts, r.binaries, r.data, r.linked, r.broken, ms(r.first), r.largest, r.pings, ms(r.pong), beat, closed(r.disconnect), ms(r.disconnectIn))
		}
	}
	w.Flush()
	if *verbose {
		for i, e := range chosen {
			for j, r := range reports[i] {
				fmt.Printf("\n== %s %d: %v, server %q\n", e.name, j+1, r.waited, r.info.ResponseHeader.Get("Server"))
				for _, s := range append(r.breaks, r.sample...) {
					fmt.Println("  ", s)
				}
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

// run performs one session.
func run(e exchange, sub string, length time.Duration, network string) (r report) {
	url := e.url
	if e.lookup != nil {
		if url, r.connectErr = e.lookup(); r.connectErr != nil {
			return r
		}
	}
	var (
		ws = wscl.New(url, wscl.NetDialer(func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext(ctx, network, addr)
		}))
		mu    sync.Mutex // guards r while the session is open
		start time.Time
		sent  time.Time
		links = newLinks(e.chain)
	)
	message := func(msg []byte, count *int) {
		plain := unpack(msg)
		if e.answer != nil {
			if a := e.answer(plain); a != "" {
				_ = ws.Send.Text([]byte(a))
			}
		}
		mu.Lock()
		defer mu.Unlock()
		*count++
		r.bytes += int64(len(msg))
		r.largest = max(r.largest, len(msg))
		if len(r.sample) < 5 {
			r.sample = append(r.sample, fmt.Sprintf("%.200q", plain))
		}
		if bytes.Contains(plain, []byte(e.want)) {
			if r.data++; r.data == 1 {
				r.first = time.Since(start)
			}
		}
		if e.chain.all || bytes.Contains(plain, []byte(e.want)) {
			switch ok, what := links.next(plain); {
			case what != "":
				if r.broken++; len(r.breaks) < 5 {
					r.breaks = append(r.breaks, what)
				}
			case ok:
				r.linked++
			}
		}
		if e.pong != "" && len(plain) < 300 && bytes.Contains(plain, []byte(e.pong)) {
			r.beat = true
		}
	}
	ws.Listen.Text(func(msg []byte) { message(msg, &r.texts) })
	ws.Listen.Binary(func(msg []byte) { message(msg, &r.binaries) })
	ws.Listen.Ping(func([]byte) { mu.Lock(); r.pings++; mu.Unlock() })
	ws.Listen.Pong(func(msg []byte) {
		mu.Lock()
		defer mu.Unlock()
		if string(msg) == "wscl" && r.pong == 0 {
			r.pong = time.Since(sent)
		}
	})

	begin := time.Now()
	if r.connectErr = ws.Connect(); r.connectErr != nil {
		r.connect = time.Since(begin)
		return r
	}
	mu.Lock()
	r.connect, r.info = time.Since(begin), ws.Info()
	start = time.Now()
	mu.Unlock()
	_ = ws.Send.Text([]byte(sub))

	ended := make(chan error, 1)
	go func() { ended <- ws.Wait() }()
	enough := time.After(length)
	beat := time.NewTicker(min(length/4, beatEvery))
	defer beat.Stop()
session:
	for {
		select {
		case r.waited = <-ended:
			break session
		case <-enough:
			break session
		case <-beat.C:
			mu.Lock()
			if r.pong == 0 {
				sent = time.Now()
			}
			mu.Unlock()
			_ = ws.Send.Ping([]byte("wscl"))
			if e.ping != "" {
				_ = ws.Send.Text([]byte(e.ping))
			}
		}
	}
	if r.waited != nil {
		r.early, r.ended = r.waited, time.Now()
		return r
	}
	begin = time.Now()
	r.disconnect = ws.Disconnect()
	r.disconnectIn = time.Since(begin)
	r.waited = <-ended
	return r
}

// links follows the chain of one session.
type links struct {
	last, prev, first *regexp.Regexp
	at                int64
	begun             bool
}

func newLinks(c numbers) *links {
	compile := func(s string) *regexp.Regexp {
		if s == "" {
			return nil
		}
		return regexp.MustCompile(s)
	}
	return &links{last: compile(c.last), prev: compile(c.prev), first: compile(c.first)}
}

// next takes the next message with market data. It reports whether the
// message continues the one before, or what is wrong.
func (l *links) next(msg []byte) (ok bool, what string) {
	if l.last == nil {
		return false, ""
	}
	get := func(re *regexp.Regexp) (int64, bool) {
		m := re.FindSubmatch(msg)
		if m == nil {
			return 0, false
		}
		n, err := strconv.ParseInt(string(m[1]), 10, 64)
		return n, err == nil
	}
	last, found := get(l.last)
	if !found {
		return false, ""
	}
	before, begun := l.at, l.begun
	l.at, l.begun = last, true
	from := last - 1
	if l.prev != nil {
		if from, found = get(l.prev); !found {
			return false, "" // a snapshot
		}
	}
	if l.first != nil {
		if from, found = get(l.first); !found {
			return false, ""
		}
		from--
	}
	if !begun || from == before {
		return begun, ""
	}
	return false, fmt.Sprintf("after %d comes a message from %d to %d", before, from, last)
}

// verdict tells in a word how the session went.
func verdict(r report) (string, bool) {
	switch {
	case r.connectErr != nil:
		return "CONNECT: " + r.connectErr.Error(), false
	case r.early != nil:
		return "ENDED at " + r.ended.UTC().Format(time.TimeOnly) + ": " + r.early.Error(), false
	case r.data == 0:
		return "NO DATA", false
	case r.broken > 0:
		return "LOST", false
	}
	return "ok", true
}

// pad makes a JSON text longer without changing what it means.
func pad(s string, limit int) string {
	n := padded
	if limit > 0 {
		n = min(n, limit)
	}
	return s + strings.Repeat(" ", max(0, n-len(s)))
}

// unpack removes the compression that some exchanges do themselves, inside
// Binary messages: gzip or bare DEFLATE. Anything else is returned as it is.
func unpack(msg []byte) []byte {
	if len(msg) > 2 && msg[0] == 0x1f && msg[1] == 0x8b {
		if z, err := gzip.NewReader(bytes.NewReader(msg)); err == nil {
			if b, err := io.ReadAll(z); err == nil {
				return b
			}
		}
	}
	if len(msg) > 0 && msg[0] != '{' && msg[0] != '[' {
		if b, err := io.ReadAll(flate.NewReader(bytes.NewReader(msg))); err == nil && len(b) > 0 {
			return b
		}
	}
	return msg
}

// extension tells what the server answered to permessage-deflate.
func extension(i wscl.Info) string {
	if i.ResponseHeader == nil {
		return "-"
	}
	v := i.ResponseHeader.Values("Sec-WebSocket-Extensions")
	if len(v) == 0 {
		return "no"
	}
	return strings.ReplaceAll(strings.Join(v, " | "), "permessage-deflate", "yes")
}

func closed(err error) string {
	var ce *wscl.CloseError
	switch {
	case err == nil:
		return "clean"
	case errors.Is(err, wscl.ErrTimeout):
		return "NO ANSWER"
	case errors.As(err, &ce):
		return ce.Error()
	}
	return err.Error()
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func ms(d time.Duration) string {
	if d == 0 {
		return "-"
	}
	return d.Round(time.Millisecond).String()
}
