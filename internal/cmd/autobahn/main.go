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

// Command autobahn runs the Autobahn|Testsuite fuzzingserver against wscl
// and checks criterion R5: no FAILED case.
//
// It starts crossbario/autobahn-testsuite in Docker or Podman, runs every
// case with an echo client, asks the server to write its reports, reads
// clients/index.json and exits with status 1 if a case failed:
//
//	go run ./internal/cmd/autobahn
//	go run ./internal/cmd/autobahn -cases '1.*,2.*'
//	go run ./internal/cmd/autobahn -server ws://127.0.0.1:9001  // a running server
//
// Cases 13.3–13.6 are UNIMPLEMENTED by design and allowed by default: the
// server accepts compression there only if the client offers
// client_max_window_bits, and wscl never does (D26), because compress/flate
// always compresses with a 32 KiB window.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pequin/wscl"
)

const agent = "wscl"

func main() {
	var (
		server  = flag.String("server", "", "URL of a running fuzzingserver; empty: start a container")
		runtime = flag.String("runtime", "", "container runtime: docker or podman; empty: whichever is installed")
		image   = flag.String("image", "docker.io/crossbario/autobahn-testsuite", "fuzzingserver image")
		port    = flag.Int("port", 9001, "local port of the container")
		cases   = flag.String("cases", "1.*,2.*,3.*,4.*,5.*,6.*,7.*,9.*,10.*,12.*,13.*", "case patterns to run")
		out     = flag.String("out", filepath.Join(os.TempDir(), "wscl-autobahn"), "report directory (mounted into the container)")
		allow   = flag.String("allow", defaultAllow, "comma-separated cases allowed to be UNIMPLEMENTED")
		timeout = flag.Duration("case-timeout", 2*time.Minute, "abort a case that takes longer")
	)
	flag.Parse()
	var allowed []string
	if *allow != "" {
		allowed = strings.Split(*allow, ",")
	}
	if err := run(*server, *runtime, *image, *port, *cases, *out, allowed, *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "autobahn: %v\n", err)
		os.Exit(1)
	}
}

// run does the work of main. It returns instead of exiting, so the
// container is stopped on every path.
func run(server, runtime, image string, port int, cases, out string, allowed []string, timeout time.Duration) error {
	base := server
	if base == "" {
		stop, err := startContainer(runtime, image, port, out, strings.Split(cases, ","))
		if err != nil {
			return err
		}
		defer stop()
		base = fmt.Sprintf("ws://127.0.0.1:%d", port)
	}

	n, err := caseCount(base)
	if err != nil {
		return fmt.Errorf("case count: %w", err)
	}
	fmt.Printf("%d cases\n", n)
	start := time.Now()
	for i := 1; i <= n; i++ {
		if err := runCase(base, i, timeout); err != nil {
			fmt.Printf("case %d: %v\n", i, err)
		}
		if i%50 == 0 || i == n {
			fmt.Printf("%d/%d done in %v\n", i, n, time.Since(start).Round(time.Second))
		}
	}
	if err := updateReports(base); err != nil {
		return fmt.Errorf("update reports: %w", err)
	}
	if server != "" {
		fmt.Println("reports are written by the server; check them there")
		return nil
	}
	report := filepath.Join(out, "clients", "index.json")
	data, err := os.ReadFile(report)
	if err != nil {
		return err
	}
	sum, problems, err := check(data, allowed)
	if err != nil {
		return fmt.Errorf("%s: %w", report, err)
	}
	fmt.Printf("%s\n%s\n", filepath.Join(out, "clients", "index.html"), sum)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Println("  " + p)
		}
		return fmt.Errorf("R5: %d cases not accepted", len(problems))
	}
	fmt.Println("R5: passed")
	return nil
}

// startContainer starts the fuzzingserver and waits until it accepts
// connections. stop removes the container.
func startContainer(runtime, image string, port int, out string, cases []string) (stop func(), err error) {
	if runtime == "" {
		for _, r := range []string{"docker", "podman"} {
			if _, err := exec.LookPath(r); err == nil {
				runtime = r
				break
			}
		}
		if runtime == "" {
			return nil, errors.New("neither docker nor podman is installed")
		}
	}
	cfgDir, err := os.MkdirTemp("", "wscl-autobahn-config")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, 0o777); err != nil {
		return nil, err
	}
	cfg, _ := json.MarshalIndent(map[string]any{
		"url":                 "ws://127.0.0.1:9001",
		"outdir":              "/reports/clients",
		"cases":               cases,
		"exclude-cases":       []string{},
		"exclude-agent-cases": map[string]any{},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(cfgDir, "fuzzingserver.json"), cfg, 0o644); err != nil {
		return nil, err
	}
	name := "wscl-autobahn-" + strconv.Itoa(os.Getpid())
	cmd := exec.Command(runtime, "run", "--rm", "-d", "--name", name,
		"-p", fmt.Sprintf("127.0.0.1:%d:9001", port),
		"-v", cfgDir+":/config", "-v", out+":/reports",
		image, "wstest", "-m", "fuzzingserver", "-s", "/config/fuzzingserver.json")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s run: %w", runtime, err)
	}
	stop = func() {
		_ = exec.Command(runtime, "stop", name).Run()
		os.RemoveAll(cfgDir)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(time.Minute); ; {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			if _, err := caseCount("ws://" + addr); err == nil {
				return stop, nil
			}
		}
		if time.Now().After(deadline) {
			stop()
			return nil, fmt.Errorf("fuzzingserver did not start on %s", addr)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// caseCount asks the server how many cases it will run.
func caseCount(base string) (int, error) {
	ws := wscl.New(base + "/getCaseCount")
	got := make(chan string, 1)
	ws.Listen.Text(func(msg []byte) { got <- string(msg) })
	if err := ws.Connect(); err != nil {
		return 0, err
	}
	_ = ws.Wait()
	select {
	case s := <-got:
		return strconv.Atoi(s)
	default:
		return 0, errors.New("no answer")
	}
}

// runCase connects to one case and echoes every message until the server
// closes the connection.
func runCase(base string, i int, timeout time.Duration) error {
	u := fmt.Sprintf("%s/runCase?case=%d&agent=%s", base, i, url.QueryEscape(agent))
	ws := wscl.New(u, wscl.SendQueue(1<<30), wscl.CloseTimeout(10*time.Second))
	ws.Listen.Text(func(msg []byte) { _ = ws.Send.Text(msg) })
	ws.Listen.Binary(func(msg []byte) { _ = ws.Send.Binary(msg) })
	if err := ws.Connect(); err != nil {
		return err
	}
	watchdog := time.AfterFunc(timeout, func() { _ = ws.Abort() })
	defer watchdog.Stop()
	_ = ws.Wait() // the reason is the server's verdict, not ours
	return nil
}

func updateReports(base string) error {
	ws := wscl.New(base + "/updateReports?agent=" + url.QueryEscape(agent))
	if err := ws.Connect(); err != nil {
		return err
	}
	_ = ws.Wait()
	return nil
}

// result is one case in index.json.
type result struct {
	Behavior      string `json:"behavior"`
	BehaviorClose string `json:"behaviorClose"`
}

// check applies R5 to index.json: OK, NON-STRICT and INFORMATIONAL pass;

// defaultAllow lists the cases that need client_max_window_bits in the
// client's offer (D26).
const defaultAllow = "13.3.*,13.4.*,13.5.*,13.6.*"

// UNIMPLEMENTED passes only for the allowed cases; anything else fails.
func check(index []byte, allowed []string) (summary string, problems []string, err error) {
	var all map[string]map[string]result
	if err := json.Unmarshal(index, &all); err != nil {
		return "", nil, err
	}
	cases, ok := all[agent]
	if !ok {
		return "", nil, fmt.Errorf("no results for agent %q", agent)
	}
	counts := map[string]int{}
	ids := make([]string, 0, len(cases))
	for id := range cases {
		ids = append(ids, id)
	}
	sortCaseIDs(ids)
	for _, id := range ids {
		r := cases[id]
		for _, b := range []string{r.Behavior, r.BehaviorClose} {
			counts[b]++
		}
		for _, b := range []string{r.Behavior, r.BehaviorClose} {
			switch {
			case b == "OK", b == "NON-STRICT", b == "INFORMATIONAL":
				continue
			case b == "UNIMPLEMENTED" && allowedCase(id, allowed):
				continue
			}
			problems = append(problems, fmt.Sprintf("%s: behavior %s, close %s", id, r.Behavior, r.BehaviorClose))
			break
		}
	}
	keys := []string{"OK", "NON-STRICT", "INFORMATIONAL", "UNIMPLEMENTED", "FAILED", "WRONG CODE", "UNCLEAN"}
	var b strings.Builder
	fmt.Fprintf(&b, "%d cases:", len(cases))
	for _, k := range keys {
		if counts[k] > 0 {
			fmt.Fprintf(&b, " %s %d", k, counts[k])
			delete(counts, k)
		}
	}
	for k, v := range counts {
		fmt.Fprintf(&b, " %s %d", k, v)
	}
	return b.String(), problems, nil
}

// allowedCase reports whether id matches one of the patterns: an exact id
// or a prefix ending in ".*".
func allowedCase(id string, patterns []string) bool {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == id || (strings.HasSuffix(p, ".*") && strings.HasPrefix(id+".", strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

// sortCaseIDs sorts ids like "9.10.2" numerically by component.
func sortCaseIDs(ids []string) {
	less := func(a, b string) bool {
		pa, pb := strings.Split(a, "."), strings.Split(b, ".")
		for i := 0; i < len(pa) && i < len(pb); i++ {
			x, _ := strconv.Atoi(pa[i])
			y, _ := strconv.Atoi(pb[i])
			if x != y {
				return x < y
			}
		}
		return len(pa) < len(pb)
	}
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && less(ids[j], ids[j-1]); j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
}
