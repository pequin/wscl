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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// record is one line of the records file (oracle §3).
type record struct {
	Src    string `json:"src"`
	Host   string `json:"host"`
	Ex     string `json:"ex"`
	Inst   string `json:"inst"`
	Sess   int    `json:"sess"`
	Op     string `json:"op"`
	RecvNs int64  `json:"recv_ns"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	RawRef string `json:"raw_ref"`
}

// sessionRecord marks the start and the end of a session.
type sessionRecord struct {
	Type        string `json:"type"` // "session"
	Src         string `json:"src"`
	Host        string `json:"host"`
	Ex          string `json:"ex"`
	Inst        string `json:"inst"`
	Sess        int    `json:"sess"`
	StartNs     int64  `json:"start_ns"`
	EndNs       int64  `json:"end_ns,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Compression string `json:"compression,omitempty"`
}

// recorder writes the records of one exchange and instance: hourly JSON
// lines files, gzipped after rotation, and a ring of raw payloads.
type recorder struct {
	dir, host, ex, inst string
	ringKeep            time.Duration
	segment             time.Duration // length of a ring file

	mu      sync.Mutex
	hour    string
	file    *os.File
	w       *bufio.Writer
	ringSeg string
	ring    *os.File
	ringOff int64
	enc     *json.Encoder
	gz      sync.WaitGroup

	// Mutations for the oracle check (§6): with probability rate a record
	// is dropped, written twice, swapped with the next one, or its hash is
	// corrupted.
	rate    float64
	rng     *rand.Rand
	held    *record
	mutated map[string]int
}

func newRecorder(dir, host, ex, inst string, rate float64, ringKeep time.Duration) (*recorder, error) {
	for _, d := range []string{"records", "ring"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	return &recorder{
		dir: dir, host: host, ex: ex, inst: inst,
		ringKeep: ringKeep, segment: 10 * time.Minute,
		rate: rate, rng: rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())),
		mutated: map[string]int{},
	}, nil
}

// message records an inbound message.
func (r *recorder) message(sess int, op string, at time.Time, payload []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.rotate(at); err != nil {
		return err
	}
	ref, err := r.raw(at, payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	rec := &record{
		Src: "wscl", Host: r.host, Ex: r.ex, Inst: r.inst, Sess: sess,
		Op: op, RecvNs: at.UnixNano(), Size: len(payload),
		SHA256: hex.EncodeToString(sum[:]), RawRef: ref,
	}
	return r.mutate(rec)
}

// mutate writes rec, or a mutation of it in the mutant instance.
func (r *recorder) mutate(rec *record) error {
	if r.held != nil {
		held := r.held
		r.held = nil
		if err := r.enc.Encode(rec); err != nil {
			return err
		}
		return r.enc.Encode(held)
	}
	if r.rate > 0 && r.rng.Float64() < r.rate {
		switch kind := []string{"drop", "duplicate", "swap", "corrupt"}[r.rng.IntN(4)]; kind {
		case "drop":
			r.mutated[kind]++
			return nil
		case "duplicate":
			r.mutated[kind]++
			if err := r.enc.Encode(rec); err != nil {
				return err
			}
		case "swap":
			r.mutated[kind]++
			r.held = rec
			return nil
		case "corrupt":
			r.mutated[kind]++
			b := []byte(rec.SHA256)
			b[0] = "0123456789abcdef"[(strings.IndexByte("0123456789abcdef", b[0])+1)%16]
			rec.SHA256 = string(b)
		}
	}
	return r.enc.Encode(rec)
}

// session records the start (end zero) or the end of a session.
func (r *recorder) session(s sessionRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := time.Unix(0, max(s.StartNs, s.EndNs))
	if err := r.rotate(at); err != nil {
		return err
	}
	s.Type, s.Src, s.Host, s.Ex, s.Inst = "session", "wscl", r.host, r.ex, r.inst
	return r.enc.Encode(s)
}

// rotate opens the records file of the hour of at. The previous one is
// gzipped in the background.
func (r *recorder) rotate(at time.Time) error {
	hour := at.UTC().Format("20060102T15")
	if hour == r.hour && r.file != nil {
		return nil
	}
	if err := r.closeFile(); err != nil {
		return err
	}
	name := filepath.Join(r.dir, "records", fmt.Sprintf("%s-%s-%s.jsonl", r.ex, r.inst, hour))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	r.hour, r.file = hour, f
	r.w = bufio.NewWriterSize(f, 64<<10)
	r.enc = json.NewEncoder(r.w)
	return nil
}

func (r *recorder) closeFile() error {
	if r.file == nil {
		return nil
	}
	if r.held != nil {
		_ = r.enc.Encode(r.held)
		r.held = nil
	}
	err := r.w.Flush()
	if cerr := r.file.Close(); err == nil {
		err = cerr
	}
	name := r.file.Name()
	r.file = nil
	r.gz.Go(func() {
		_ = gzipFile(name)
	})
	return err
}

// raw appends payload to the current ring file and returns its reference.
// Ring files older than ringKeep are removed.
func (r *recorder) raw(at time.Time, payload []byte) (string, error) {
	seg := at.UTC().Truncate(r.segment).Format("20060102T1504")
	if seg != r.ringSeg || r.ring == nil {
		if r.ring != nil {
			r.ring.Close()
		}
		name := fmt.Sprintf("%s-%s-%s.bin", r.ex, r.inst, seg)
		f, err := os.OpenFile(filepath.Join(r.dir, "ring", name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return "", err
		}
		r.ring, r.ringSeg, r.ringOff = f, seg, st.Size()
		r.prune(at)
	}
	ref := fmt.Sprintf("ring/%s-%s-%s.bin:%d", r.ex, r.inst, seg, r.ringOff)
	n, err := r.ring.Write(payload)
	r.ringOff += int64(n)
	return ref, err
}

// prune removes the ring files of this recorder that ended by
// at - ringKeep.
func (r *recorder) prune(at time.Time) {
	dir := filepath.Join(r.dir, "ring")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	prefix := r.ex + "-" + r.inst + "-"
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".bin") {
			continue
		}
		start, err := time.Parse("20060102T1504", strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".bin"))
		if err == nil && !start.Add(r.segment).After(at.Add(-r.ringKeep)) {
			os.Remove(filepath.Join(dir, name))
		}
	}
}

// flush writes buffered records to the file.
func (r *recorder) flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.w == nil {
		return nil
	}
	return r.w.Flush()
}

// close flushes and gzips the last file and waits for the compression.
func (r *recorder) close() error {
	r.mu.Lock()
	err := r.closeFile()
	if r.ring != nil {
		r.ring.Close()
		r.ring = nil
	}
	r.mu.Unlock()
	r.gz.Wait()
	return err
}

// mutations returns how many records were mutated, by kind.
func (r *recorder) mutations() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := make(map[string]int, len(r.mutated))
	maps.Copy(m, r.mutated)
	return m
}

// gzipFile compresses name into name.gz and removes name. An existing
// name.gz (a restart within the same hour) is kept: the new one gets a
// suffix.
func gzipFile(name string) error {
	in, err := os.Open(name)
	if err != nil {
		return err
	}
	defer in.Close()
	out := name + ".gz"
	for i := 1; ; i++ {
		if _, err := os.Stat(out); os.IsNotExist(err) {
			break
		}
		out = fmt.Sprintf("%s.%d.gz", name, i)
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	if _, err := io.Copy(zw, in); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		os.Remove(out)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Remove(name)
}
