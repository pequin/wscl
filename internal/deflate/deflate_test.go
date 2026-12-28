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

package deflate

import (
	"bytes"
	"compress/flate"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDecompressRFCExamples uses the payloads of RFC 7692 §7.2.3.
func TestDecompressRFCExamples(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{"7.2.3.1 single message", "f248cdc9c90700"},
		{"7.2.3.3 stored block", "000500faff48656c6c6f00"},
		{"7.2.3.4 BFINAL set", "f348cdc9c90700"},
		{"7.2.3.5 two blocks", "f24805000000ffffcac9c90700"},
	}
	for _, takeover := range []bool{false, true} {
		for _, tt := range tests {
			d := NewDecompressor(takeover)
			got, err := d.Decompress(nil, unhex(t, tt.payload))
			if err != nil || string(got) != "Hello" {
				t.Errorf("%s (takeover %v): got %q, %v", tt.name, takeover, got, err)
			}
		}
	}

	// 7.2.3.2: the second "Hello" refers to the first through the window.
	d := NewDecompressor(true)
	for i, payload := range []string{"f248cdc9c90700", "f200110000"} {
		got, err := d.Decompress(nil, unhex(t, payload))
		if err != nil || string(got) != "Hello" {
			t.Fatalf("7.2.3.2 message %d: got %q, %v", i, got, err)
		}
	}
}

// A sender may end a block with BFINAL and go on after it, so that one
// message is several DEFLATE streams. Nothing of it may be lost. The payloads
// are produced by zlib with Z_FINISH and Z_SYNC_FLUSH.
func TestDecompressSeveralStreams(t *testing.T) {
	const (
		bids = `{"bids":[["49161.0","0.11394"]]}`
		asks = `{"asks":[["49171.0","1.40022"]]}`
	)
	for _, takeover := range []bool{false, true} {
		d := NewDecompressor(takeover)
		for _, tt := range []struct{ name, payload, want string }{
			{"final, final", "ab564aca4c2956b28a8e5632b1343433d43350d25132d0333434b634518a8dad0500ab564a2cce2e56b28a8e5632b1343437d43350d25132d43331303032528a8dad050000", bids + asks},
			{"final, sync", "ab564aca4c2956b28a8e5632b1343433d43350d25132d0333434b634518a8dad0500aa564a2cce2e56b28a8e5632b1343437d43350d25132d43331303032528a8dad0500", bids + asks},
			{"final", "ab564aca4c2956b28a8e5632b1343433d43350d25132d0333434b634518a8dad050000", bids},
			{"final without the padding byte", "ab564aca4c2956b28a8e5632b1343433d43350d25132d0333434b634518a8dad0500", bids},
		} {
			got, err := d.Decompress(nil, unhex(t, tt.payload))
			if err != nil || string(got) != tt.want {
				t.Errorf("%s (takeover %v): got %q, %v", tt.name, takeover, got, err)
			}
		}
	}

	// The window goes on across the streams and the messages: the second
	// stream, "Hello" as a reference (RFC 7692 §7.2.3.2), finds the first.
	d := NewDecompressor(true)
	for i, tt := range []struct{ payload, want string }{
		{"f348cdc9c90700" + "f200110000", "HelloHello"},
		{"f200110000", "Hello"},
	} {
		if got, err := d.Decompress(nil, unhex(t, tt.payload)); err != nil || string(got) != tt.want {
			t.Errorf("window, message %d: got %q, %v", i, got, err)
		}
	}

	// The second stream of the second message refers to the first message.
	d = NewDecompressor(true)
	for i, tt := range []struct{ payload, want string }{
		{"aa562a2e294a4dcc55b2524a2a492e2d4e297128294a4c4955d2514a492c4954b232ac0500", `{"stream":"btcusdt@trade","data":1}`},
		{"aba8ac0200aa26ac0a00", `xyz{"stream":"btcusdt@trade","data":1}`},
	} {
		if got, err := d.Decompress(nil, unhex(t, tt.payload)); err != nil || string(got) != tt.want {
			t.Errorf("window of an earlier message, message %d: got %q, %v", i, got, err)
		}
	}

	// What follows a final block must be DEFLATE as well.
	if got, err := NewDecompressor(true).Decompress(nil, unhex(t, "f348cdc9c90700"+"ffffffff")); err == nil {
		t.Errorf("garbage after a final block accepted: %q", got)
	}
}

// Random messages of one to four streams, each compressed with the window that
// the ones before it have left, across messages too.
func TestDecompressRandomStreams(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	d := NewDecompressor(true)
	var sent []byte
	for i := range 200 {
		var payload bytes.Buffer
		var want []byte
		for range 1 + rnd.IntN(4) {
			part := make([]byte, rnd.IntN(3)*rnd.IntN(30_000))
			for j := range part {
				part[j] = "0123456789,.[]\""[rnd.IntN(15)]
			}
			if n := min(len(sent), len(part)); n > 0 { // something to refer to
				copy(part, sent[len(sent)-n:][:n/2])
			}
			w, _ := flate.NewWriterDict(&payload, flate.BestSpeed, sent[max(0, len(sent)-windowSize):])
			_, _ = w.Write(part)
			_ = w.Close() // BFINAL
			want, sent = append(want, part...), append(sent, part...)
		}
		payload.WriteByte(0)
		got, err := d.Decompress(nil, payload.Bytes())
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("message %d: %d bytes, %v; want %d", i, len(got), err, len(want))
		}
	}
}

// TestDecompressZlibVectors uses payloads produced by zlib (Python,
// raw deflate, Z_SYNC_FLUSH, tail removed): an independent implementation.
func TestDecompressZlibVectors(t *testing.T) {
	type vec struct{ plain, payload string }
	streams := map[bool][]vec{
		true: {
			{"7b2265223a227472616465222c2273223a2242544355534454222c2270223a2239373030302e3130222c2271223a22302e303132227d", "aa564a55b2522a294a4c4955d2512a06b29d429c43835d4280bc0220cfd2dcc0c040cfd000c82d04720df40c0c8d946a0100"},
			{"7b2265223a227472616465222c2273223a2242544355534454222c2270223a2239373030302e3230222c2271223a22302e353030227d", "aa264a97114297a98181522d00"},
			{"", "00"},
			{"d09fd180d0b8d0b2d0b5d1822c20d0bcd0b8d18021", "001500eaffd09fd180d0b8d0b2d0b5d1822c20d0bcd0b8d1802100"},
		},
		false: {
			{"7b2265223a227472616465222c2273223a2242544355534454222c2270223a2239373030302e3130222c2271223a22302e303132227d", "aa564a55b2522a294a4c4955d2512a06b29d429c43835d4280bc0220cfd2dcc0c040cfd000c82d04720df40c0c8d946a0100"},
			{"7b2265223a227472616465222c2273223a2242544355534454222c2270223a2239373030302e3230222c2271223a22302e353030227d", "aa564a55b2522a294a4c4955d2512a06b29d429c43835d4280bc0220cfd2dcc0c040cfc800c82d04720df44c0d0c946a0100"},
			{"", "00"},
			{"d09fd180d0b8d0b2d0b5d1822c20d0bcd0b8d18021", "001500eaffd09fd180d0b8d0b2d0b5d1822c20d0bcd0b8d1802100"},
		},
	}
	for takeover, vecs := range streams {
		d := NewDecompressor(takeover)
		for i, v := range vecs {
			got, err := d.Decompress(nil, unhex(t, v.payload))
			if err != nil || !bytes.Equal(got, unhex(t, v.plain)) {
				t.Fatalf("takeover %v, message %d: got %q, %v", takeover, i, got, err)
			}
		}
	}

	// server_max_window_bits=9: a smaller window needs nothing special.
	got, err := NewDecompressor(true).Decompress(nil, unhex(t, "4a4c4a4e494d4bcfc8cc4a1c658db24659c3940500"))
	if err != nil || string(got) != string(bytes.Repeat([]byte("abcdefghij"), 100)) {
		t.Fatalf("window bits 9: got %q, %v", got, err)
	}
}

func messages(r *rand.Rand) [][]byte {
	var msgs [][]byte
	sizes := []int{0, 1, 511, 512, 1000, windowSize - 1, windowSize, windowSize + 1, 3 * windowSize, 1 << 20}
	for _, n := range sizes {
		text := make([]byte, n)
		for i := range text {
			text[i] = "abcdefgh {}\":,0123456789"[r.IntN(24)]
		}
		noise := make([]byte, n)
		for i := range noise {
			noise[i] = byte(r.Uint32())
		}
		msgs = append(msgs, text, noise)
	}
	trade := []byte(`{"e":"trade","E":1766312345123,"s":"BTCUSDT","t":4242424242,"p":"97000.10","q":"0.01200000","T":1766312345122,"m":true,"M":true}`)
	for range 200 {
		msgs = append(msgs, bytes.Repeat(trade, 1+r.IntN(8)))
	}
	r.Shuffle(len(msgs), func(i, j int) { msgs[i], msgs[j] = msgs[j], msgs[i] })
	return msgs
}

func TestRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	msgs := messages(r)
	for _, clientTakeover := range []bool{false, true} {
		t.Run(fmt.Sprintf("takeover=%v", clientTakeover), func(t *testing.T) {
			c := NewCompressor(clientTakeover)
			d := NewDecompressor(clientTakeover)
			var wire, plain []byte
			var compressedTotal, plainTotal int
			for i, m := range msgs {
				wire = c.Compress(wire[:0], m)
				if bytes.HasSuffix(wire, syncTail) && len(m) > 0 {
					t.Fatalf("message %d: sync tail not removed", i)
				}
				var err error
				plain, err = d.Decompress(plain[:0], wire)
				if err != nil || !bytes.Equal(plain, m) {
					t.Fatalf("message %d (%d bytes): round trip failed: %v", i, len(m), err)
				}
				compressedTotal += len(wire)
				plainTotal += len(m)
			}
			t.Logf("%d messages: %d → %d bytes", len(msgs), plainTotal, compressedTotal)
		})
	}
}

// TestContextTakeoverShrinks checks that the window is really shared: a
// repeated message compresses to a few bytes only with context takeover.
// compress/flate at BestSpeed keeps history only for blocks of 128 bytes
// and more; every compressed message is at least MinCompressSize.
func TestContextTakeoverShrinks(t *testing.T) {
	msg := make([]byte, 0, MinCompressSize)
	for i := 0; len(msg) < MinCompressSize; i++ {
		msg = fmt.Appendf(msg, `{"e":"depthUpdate","U":%d,"b":[["97000.%02d","0.5"]]}`, i*7919%1000, i%100)
	}
	for _, takeover := range []bool{false, true} {
		c := NewCompressor(takeover)
		first := len(c.Compress(nil, msg))
		second := len(c.Compress(nil, msg))
		if takeover && second >= first/4 {
			t.Errorf("takeover: second message %d bytes, first %d", second, first)
		}
		if !takeover && second != first {
			t.Errorf("no takeover: second message %d bytes, first %d", second, first)
		}
	}
}

// TestRelease: a compressor may begin anew at any message, whether the other
// side keeps its window or not.
func TestRelease(t *testing.T) {
	for _, takeover := range []bool{false, true} {
		c, d := NewCompressor(takeover), NewDecompressor(takeover)
		if c.Held() {
			t.Error("a new compressor holds memory")
		}
		c.Release()
		for i := range 3000 {
			msg := bytes.Repeat([]byte(`{"method":"SUBSCRIBE","params":["btcusdt@trade"]}`), 1+rand.IntN(100))
			for range 20 {
				msg[rand.IntN(len(msg))] = byte(rand.Uint32())
			}
			got, err := d.Decompress(nil, c.Compress(nil, msg))
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("takeover %v, message %d: %v", takeover, i, err)
			}
			if !c.Held() {
				t.Fatal("a used compressor holds nothing")
			}
			if rand.IntN(3) == 0 {
				if c.Release(); c.Held() {
					t.Fatal("still held")
				}
			}
		}
	}
}

// TestDecompressAppends checks that Decompress keeps the existing content of
// dst and that the window ignores it.
func TestDecompressAppends(t *testing.T) {
	c := NewCompressor(true)
	d := NewDecompressor(true)
	dst := []byte("prefix:")
	for i := range 3 {
		msg := []byte(fmt.Sprintf("message %d, message %d", i, i))
		var err error
		dst, err = d.Decompress(dst[:7], c.Compress(nil, msg))
		if err != nil || string(dst) != "prefix:"+string(msg) {
			t.Fatalf("got %q, %v", dst, err)
		}
	}
}

func TestDecompressCorrupt(t *testing.T) {
	good := NewCompressor(false).Compress(nil, bytes.Repeat([]byte("hello world "), 100))
	tests := map[string][]byte{
		"reserved block type": {0x07},
		"truncated":           good[:len(good)/2],
		"bad stored length":   unhex(t, "000500fbff48656c6c6f"),
		"garbage":             []byte("this is not deflate data at all"),
	}
	for name, payload := range tests {
		for _, takeover := range []bool{false, true} {
			dst := []byte("keep")
			got, err := NewDecompressor(takeover).Decompress(dst, payload)
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("%s (takeover %v): err = %v, want ErrCorrupt", name, takeover, err)
			}
			if string(got) != "keep" {
				t.Errorf("%s: dst changed to %q", name, got)
			}
		}
	}
}

func TestWindowBounded(t *testing.T) {
	d := NewDecompressor(true)
	c := NewCompressor(true)
	r := rand.New(rand.NewPCG(1, 1))
	for range 2000 {
		msg := make([]byte, r.IntN(3000))
		for i := range msg {
			msg[i] = byte('a' + r.IntN(4))
		}
		if _, err := d.Decompress(nil, c.Compress(nil, msg)); err != nil {
			t.Fatal(err)
		}
		if len(d.window) > 2*windowSize || cap(d.window) > 2*windowSize {
			t.Fatalf("window grew to len %d cap %d", len(d.window), cap(d.window))
		}
	}
}

func TestSteadyStateAllocs(t *testing.T) {
	msg := bytes.Repeat([]byte(`{"e":"trade","s":"BTCUSDT","p":"97000.10"}`), 30)
	for _, takeover := range []bool{false, true} {
		c := NewCompressor(takeover)
		d := NewDecompressor(takeover)
		wire := make([]byte, 0, 4096)
		plain := make([]byte, 0, 4096)
		run := func() {
			wire = c.Compress(wire[:0], msg)
			var err error
			if plain, err = d.Decompress(plain[:0], wire); err != nil {
				t.Fatal(err)
			}
		}
		run() // warm up: the flate state is allocated once
		if allocs := testing.AllocsPerRun(50, run); allocs > 0 {
			t.Errorf("takeover %v: %v allocations per message", takeover, allocs)
		}
	}
}

func FuzzInflate(f *testing.F) {
	f.Add([]byte("f248cdc9c90700"), true)
	f.Add(unhex(f, "f248cdc9c90700"), false)
	f.Add(unhex(f, "000500faff48656c6c6f00"), true)
	f.Add([]byte{0x07}, false)
	f.Fuzz(func(t *testing.T, payload []byte, takeover bool) {
		if len(payload) > 1<<12 {
			return
		}
		d := NewDecompressor(takeover)
		if out, err := d.Decompress(nil, payload); err == nil && takeover {
			// A clean result must survive a round trip through our own
			// compressor in a fresh pair.
			c, d2 := NewCompressor(true), NewDecompressor(true)
			back, err := d2.Decompress(nil, c.Compress(nil, out))
			if err != nil || !bytes.Equal(back, out) {
				t.Fatalf("round trip of inflated output failed: %v", err)
			}
		}
	})
}

func BenchmarkCompress(b *testing.B) {
	msg := bytes.Repeat([]byte(`{"e":"trade","s":"BTCUSDT","p":"97000.10","q":"0.012"}`), 20)
	for _, takeover := range []bool{false, true} {
		b.Run(fmt.Sprintf("takeover=%v", takeover), func(b *testing.B) {
			c := NewCompressor(takeover)
			buf := make([]byte, 0, 4096)
			b.SetBytes(int64(len(msg)))
			for b.Loop() {
				buf = c.Compress(buf[:0], msg)
			}
		})
	}
}

func BenchmarkDecompress(b *testing.B) {
	msg := bytes.Repeat([]byte(`{"e":"trade","s":"BTCUSDT","p":"97000.10","q":"0.012"}`), 20)
	for _, takeover := range []bool{false, true} {
		b.Run(fmt.Sprintf("takeover=%v", takeover), func(b *testing.B) {
			// Without takeover every message is independent, so one payload
			// can be inflated repeatedly; with takeover the benchmark
			// inflates a fresh stream of identical messages.
			c := NewCompressor(takeover)
			d := NewDecompressor(takeover)
			buf := make([]byte, 0, 4096)
			b.SetBytes(int64(len(msg)))
			for b.Loop() {
				b.StopTimer()
				wire := c.Compress(nil, msg)
				b.StartTimer()
				var err error
				if buf, err = d.Decompress(buf[:0], wire); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSourceEOF(t *testing.T) {
	s := source{data: []byte{1}, tail: []byte{2}}
	buf := make([]byte, 4)
	if n, err := s.Read(buf); n != 1 || err != nil || buf[0] != 1 {
		t.Fatalf("Read data = %d, %v", n, err)
	}
	if c, err := s.ReadByte(); c != 2 || err != nil {
		t.Fatalf("ReadByte tail = %d, %v", c, err)
	}
	if n, err := s.Read(buf); n != 0 || err == nil {
		t.Fatalf("Read at end = %d, %v", n, err)
	}
	if _, err := s.ReadByte(); err == nil {
		t.Fatal("ReadByte at end succeeded")
	}
}
