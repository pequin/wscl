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
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestTable(t *testing.T) {
	names := map[string]bool{}
	for _, e := range exchanges {
		if names[e.name] {
			t.Errorf("%s: twice", e.name)
		}
		names[e.name] = true
		if (e.url == "") == (e.lookup == nil) {
			t.Errorf("%s: want a URL or a lookup", e.name)
		}
		if e.want == "" || !json.Valid([]byte(e.sub)) || !json.Valid([]byte(pad(e.sub, e.limit))) {
			t.Errorf("%s: bad subscription", e.name)
		}
		for _, re := range []string{e.chain.last, e.chain.prev, e.chain.first} {
			if _, err := regexp.Compile(re); err != nil {
				t.Errorf("%s: %v", e.name, err)
			}
		}
	}
}

func TestPad(t *testing.T) {
	for _, tt := range []struct{ len, limit, want int }{{10, 0, padded}, {10, 512, 512}, {900, 0, 900}} {
		if got := pad(strings.Repeat("x", tt.len), tt.limit); len(got) != tt.want {
			t.Errorf("pad(%d, %d) = %d bytes, want %d", tt.len, tt.limit, len(got), tt.want)
		}
	}
}

func TestLinks(t *testing.T) {
	for _, tt := range []struct {
		name           string
		chain          numbers
		msgs           []string
		linked, broken int
	}{
		{"none", numbers{}, []string{`{"u":1}`}, 0, 0},
		{"by one", numbers{last: number("t")}, []string{`{"t":5}`, `{"t":6}`, `{"x":0}`, `{"t": "7"}`, `{"t":9}`}, 2, 1},
		{"previous", numbers{last: number("id"), prev: number("prev")},
			[]string{`{"id":5}`, `{"prev":5,"id":9}`, `{"prev":9,"id":12}`, `{"prev":13,"id":14}`}, 2, 1},
		{"first", numbers{last: number("u"), first: number("U")},
			[]string{`{"U":1,"u":5}`, `{"U":6,"u":6}`, `{"U":8,"u":9}`, `{"U":10,"u":11}`}, 2, 1},
	} {
		l := newLinks(tt.chain)
		linked, broken := 0, 0
		for _, m := range tt.msgs {
			ok, what := l.next([]byte(m))
			if ok {
				linked++
			}
			if what != "" {
				broken++
			}
		}
		if linked != tt.linked || broken != tt.broken {
			t.Errorf("%s: %d linked, %d broken; want %d, %d", tt.name, linked, broken, tt.linked, tt.broken)
		}
	}
}

func TestUnpack(t *testing.T) {
	const plain = `{"tick":1}`
	var gz, fl bytes.Buffer
	g := gzip.NewWriter(&gz)
	_, _ = g.Write([]byte(plain))
	_ = g.Close()
	f, _ := flate.NewWriter(&fl, flate.BestSpeed)
	_, _ = f.Write([]byte(plain))
	_ = f.Close()
	for name, msg := range map[string][]byte{"plain": []byte(plain), "gzip": gz.Bytes(), "deflate": fl.Bytes()} {
		if got := string(unpack(msg)); got != plain {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := string(unpack([]byte("pong"))); got != "pong" {
		t.Errorf("text: %q", got)
	}
}

func TestAnswers(t *testing.T) {
	for _, tt := range []struct {
		answer    func([]byte) string
		msg, want string
	}{
		{htx, `{"ping":1492420473027}`, `{"pong":1492420473027}`},
		{htx, `{"tick":{}}`, ""},
		{bingx, `Ping`, "Pong"},
		{bingx, `{"code":0}`, ""},
		{cryptocom, `{"id":15,"method":"public/heartbeat","code":0}`, `{"id":15,"method":"public/respond-heartbeat"}`},
		{cryptocom, `{"id":-1,"method":"subscribe"}`, ""},
	} {
		if got := tt.answer([]byte(tt.msg)); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.msg, got, tt.want)
		}
	}
}
