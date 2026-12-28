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

package frame

import (
	"bytes"
	"fmt"
	"testing"
)

// maskRef is the byte-by-byte reference from RFC 6455 §5.3.
func maskRef(key [4]byte, pos int, b []byte) int {
	for i := range b {
		b[i] ^= key[(pos+i)&3]
	}
	return (pos + len(b)) & 3
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 3)
	}
	return b
}

func TestMaskMatchesReference(t *testing.T) {
	key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	src := pattern(1024 + 16)
	for offset := range 16 { // misaligned slices
		for n := 0; n <= 1024; n++ {
			for pos := range 8 { // including pos >= 4
				got := bytes.Clone(src[offset : offset+n])
				want := bytes.Clone(got)
				gp := Mask(key, pos, got)
				wp := maskRef(key, pos, want)
				if gp != wp || !bytes.Equal(got, want) {
					t.Fatalf("offset %d, n %d, pos %d: Mask differs from reference", offset, n, pos)
				}
			}
		}
	}
}

func TestMaskRFCExample(t *testing.T) {
	// RFC 6455 §5.7: "Hello" masked with 37 fa 21 3d.
	b := []byte("Hello")
	Mask([4]byte{0x37, 0xfa, 0x21, 0x3d}, 0, b)
	if want := []byte{0x7f, 0x9f, 0x4d, 0x51, 0x58}; !bytes.Equal(b, want) {
		t.Errorf("masked = %x, want %x", b, want)
	}
}

func TestMaskInPieces(t *testing.T) {
	key := [4]byte{9, 8, 7, 6}
	src := pattern(300)
	want := bytes.Clone(src)
	maskRef(key, 0, want)
	for split1 := 0; split1 <= len(src); split1 += 7 {
		for split2 := split1; split2 <= len(src); split2 += 13 {
			got := bytes.Clone(src)
			pos := Mask(key, 0, got[:split1])
			pos = Mask(key, pos, got[split1:split2])
			Mask(key, pos, got[split2:])
			if !bytes.Equal(got, want) {
				t.Fatalf("splits %d/%d: pieces differ from whole", split1, split2)
			}
		}
	}
}

func TestMaskInvolution(t *testing.T) {
	key := [4]byte{0xAA, 0x55, 0x0F, 0xF0}
	src := pattern(777)
	b := bytes.Clone(src)
	Mask(key, 3, b)
	Mask(key, 3, b)
	if !bytes.Equal(b, src) {
		t.Error("masking twice does not restore the input")
	}
}

func FuzzMask(f *testing.F) {
	f.Add([]byte("Hello"), uint32(0x37fa213d), 0, 2)
	f.Add(pattern(100), uint32(1), 3, 50)
	f.Fuzz(func(t *testing.T, b []byte, k uint32, pos, split int) {
		key := [4]byte{byte(k >> 24), byte(k >> 16), byte(k >> 8), byte(k)}
		if split < 0 {
			split = -split
		}
		split %= len(b) + 1
		if pos < 0 {
			pos = -pos
		}
		want := bytes.Clone(b)
		wp := maskRef(key, pos&3, want)
		got := bytes.Clone(b)
		p := Mask(key, pos, got[:split])
		p = Mask(key, p, got[split:])
		if p != wp || !bytes.Equal(got, want) {
			t.Fatalf("Mask in two pieces differs from reference")
		}
	})
}

func BenchmarkMask(b *testing.B) {
	key := [4]byte{1, 2, 3, 4}
	for _, n := range []int{16, 125, 1024, 32 << 10, 1 << 20} {
		buf := pattern(n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				Mask(key, 1, buf)
			}
		})
	}
}

func BenchmarkHeader(b *testing.B) {
	h := Header{Fin: true, Opcode: Binary, Masked: true, Key: [4]byte{1, 2, 3, 4}, Length: 32 << 10}
	enc := AppendHeader(nil, h)
	buf := make([]byte, 0, MaxHeaderSize)
	b.Run("Append", func(b *testing.B) {
		for b.Loop() {
			buf = AppendHeader(buf[:0], h)
		}
	})
	b.Run("Decode", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := Decode(enc); err != nil {
				b.Fatal(err)
			}
		}
	})
}
