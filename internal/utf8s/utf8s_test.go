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

package utf8s

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
	"unicode/utf8"
)

// completions are continuation bytes that cover every allowed range edge.
var completions = []byte{0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF}

// completableMemo caches completable for tails of at most 3 bytes.
var completableMemo = map[string]bool{}

// completable reports whether 1–3 continuation bytes turn the incomplete
// tail into valid UTF-8 (brute force over the range edges, memoized).
func completable(tail []byte) bool {
	if v, ok := completableMemo[string(tail)]; ok {
		return v
	}
	buf := bytes.Clone(tail)
	var try func(depth int) bool
	try = func(depth int) bool {
		if depth == 0 {
			return false
		}
		for _, c := range completions {
			buf = append(buf, c)
			ok := utf8.Valid(buf) || try(depth-1)
			buf = buf[:len(buf)-1]
			if ok {
				return true
			}
		}
		return false
	}
	v := try(3)
	completableMemo[string(tail)] = v
	return v
}

// validPrefix is the reference: b can still become valid UTF-8, that is, it
// decodes cleanly up to an incomplete tail that some continuation completes.
func validPrefix(b []byte) bool {
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			return len(b)-i < utf8.UTFMax && completable(b[i:])
		}
		i += size
	}
	return true
}

// failIndex is the reference fail-fast position: the number of bytes after
// which the stream is known to be invalid, or -1 if every prefix is fine.
func failIndex(b []byte) int {
	for i := 1; i <= len(b); i++ {
		if !validPrefix(b[:i]) {
			return i
		}
	}
	return -1
}

// check feeds b in the given pieces and compares every observable result
// with the references.
func check(t *testing.T, b []byte, cuts []int) {
	t.Helper()
	checkFail(t, b, cuts, failIndex(b))
}

// checkAllCuts checks b split once at every position.
func checkAllCuts(t *testing.T, b []byte) {
	t.Helper()
	fail := failIndex(b)
	for cut := 0; cut <= len(b); cut++ {
		checkFail(t, b, []int{cut}, fail)
	}
}

func checkFail(t *testing.T, b []byte, cuts []int, fail int) {
	t.Helper()
	var v Validator
	prev := 0
	for _, cut := range append(cuts, len(b)) {
		ok := v.Write(b[prev:cut])
		if wantOK := fail < 0 || fail > cut; ok != wantOK {
			t.Fatalf("%x cut at %v: Write up to %d = %v, want %v", b, cuts, cut, ok, wantOK)
		}
		prev = cut
	}
	if got, want := v.Complete(), utf8.Valid(b); got != want {
		t.Fatalf("%x cut at %v: Complete = %v, want %v", b, cuts, got, want)
	}
}

func TestCases(t *testing.T) {
	tests := []string{
		"", "a", "hello, world", "Привет", "κόσμε", "日本語", "😀", "\U0010FFFF", "\uFFFD",
		"\x80", "\xBF", "\xC0\x80", "\xC1\xBF", "\xC2", "\xC2\x7F", "\xC2\x80",
		"\xE0\x80\x80", "\xE0\x9F\xBF", "\xE0\xA0\x80", "\xED\x9F\xBF", "\xED\xA0\x80", "\xED\xBF\xBF",
		"\xEF\xBF\xBF", "\xF0\x8F\xBF\xBF", "\xF0\x90\x80\x80", "\xF4\x8F\xBF\xBF", "\xF4\x90\x80\x80",
		"\xF5\x80\x80\x80", "\xFE", "\xFF", "\xF0\x90\x80", "\xE2\x82",
		// Autobahn 6.3.1: fails on the 4th byte of the 2nd character.
		"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80\x65\x64\x69\x74\x65\x64",
		"01234567\xC2\x80abcdefgh", "abcdefgh\xFF", "abcdefghijklmnop",
	}
	for _, s := range tests {
		b := []byte(s)
		checkAllCuts(t, b)
		cuts := make([]int, len(b))
		for i := range cuts {
			cuts[i] = i
		}
		check(t, b, cuts) // byte by byte
	}
}

// TestAllShortSequences checks, split at every point: every 1- and 2-byte
// sequence; every 3-byte sequence with a multi-byte lead (an ASCII or
// continuation lead reduces to the 2-byte case); and 4-byte sequences with a
// multi-byte lead over the range-edge bytes.
func TestAllShortSequences(t *testing.T) {
	for b0 := range 256 {
		checkAllCuts(t, []byte{byte(b0)})
		for b1 := range 256 {
			checkAllCuts(t, []byte{byte(b0), byte(b1)})
		}
	}
	// The exhaustive part is pure computation: the race detector adds only
	// time to it, so it runs in normal mode only.
	if testing.Short() || raceEnabled {
		return
	}
	for b0 := 0xC0; b0 < 256; b0++ {
		for b1 := range 256 {
			for b2 := range 256 {
				checkAllCuts(t, []byte{byte(b0), byte(b1), byte(b2)})
			}
		}
	}
	edges := []byte{0x00, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC2, 0xDF, 0xE0, 0xE1, 0xED, 0xEF, 0xF0, 0xF1, 0xF4, 0xF5, 0xFF}
	for b0 := 0xC0; b0 < 256; b0++ {
		for _, b1 := range edges {
			for _, b2 := range edges {
				for _, b3 := range edges {
					checkAllCuts(t, []byte{byte(b0), b1, b2, b3})
				}
			}
		}
	}
}

func TestRandomAgainstUTF8Valid(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	alphabet := []byte("aZ09 \xC2\x80\xDF\xBF\xE0\xA0\xED\x9F\xEF\xF0\x90\xF4\x8F\xF5\xFF")
	for range 20000 {
		b := make([]byte, r.IntN(40))
		for i := range b {
			if r.IntN(4) == 0 {
				b[i] = byte(r.IntN(256))
			} else {
				b[i] = alphabet[r.IntN(len(alphabet))]
			}
		}
		var cuts []int
		for c := 0; c < len(b); c += 1 + r.IntN(9) {
			cuts = append(cuts, c)
		}
		check(t, b, cuts)
	}
}

func TestStickyRejectAndReset(t *testing.T) {
	var v Validator
	if v.Write([]byte{0xFF}) {
		t.Fatal("0xFF accepted")
	}
	if v.Write([]byte("abc")) || v.Complete() {
		t.Fatal("validator recovered without Reset")
	}
	v.Reset()
	if !v.Write([]byte("ok")) || !v.Complete() {
		t.Fatal("Reset did not restore the validator")
	}
	v.Write([]byte{0xE2, 0x82})
	if v.Complete() {
		t.Fatal("incomplete sequence reported complete")
	}
	v.Reset()
	if !v.Complete() {
		t.Fatal("Reset left a pending sequence")
	}
}

func TestNoAllocs(t *testing.T) {
	var v Validator
	p := []byte("Привет, мир! Hello, world! 😀")
	if allocs := testing.AllocsPerRun(100, func() { v.Reset(); v.Write(p) }); allocs != 0 {
		t.Errorf("allocations per run = %v, want 0", allocs)
	}
}

func FuzzUTF8Stream(f *testing.F) {
	f.Add([]byte("Привет"), uint8(3), uint8(5))
	f.Add([]byte("\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80"), uint8(1), uint8(12))
	f.Add([]byte("\xF4\x90\x80\x80"), uint8(1), uint8(2))
	f.Fuzz(func(t *testing.T, b []byte, c1, c2 uint8) {
		if len(b) > 256 {
			b = b[:256]
		}
		x, y := int(c1)%(len(b)+1), int(c2)%(len(b)+1)
		if x > y {
			x, y = y, x
		}
		check(t, b, []int{x, y})
	})
}

func BenchmarkWrite(b *testing.B) {
	inputs := map[string][]byte{
		"ascii":    bytes.Repeat([]byte(`{"e":"trade","s":"BTCUSDT","p":"97000.10"}`), 100),
		"cyrillic": bytes.Repeat([]byte("Привет, мир! "), 300),
		"mixed":    bytes.Repeat([]byte("price: 97000 ₿ 😀 κόσμε "), 150),
	}
	for name, in := range inputs {
		b.Run(fmt.Sprint(name), func(b *testing.B) {
			b.SetBytes(int64(len(in)))
			var v Validator
			for b.Loop() {
				v.Reset()
				v.Write(in)
			}
		})
	}
}
