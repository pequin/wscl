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
	"errors"
	"testing"
)

func TestOpcode(t *testing.T) {
	for op := range Opcode(16) {
		wantControl := op >= 8
		wantReserved := !(op == 0 || op == 1 || op == 2 || op == 8 || op == 9 || op == 10)
		if op.IsControl() != wantControl {
			t.Errorf("Opcode(%#x).IsControl() = %v", byte(op), !wantControl)
		}
		if op.IsReserved() != wantReserved {
			t.Errorf("Opcode(%#x).IsReserved() = %v", byte(op), !wantReserved)
		}
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	lengths := []uint64{0, 1, 125, 126, 127, 0xFFFF, 0x10000, 1 << 32, MaxLength}
	key := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
	for _, length := range lengths {
		for _, masked := range []bool{false, true} {
			for bits := range 16 {
				h := Header{
					Fin: bits&1 != 0, RSV1: bits&2 != 0, RSV2: bits&4 != 0, RSV3: bits&8 != 0,
					Opcode: Binary, Masked: masked, Length: length,
				}
				if masked {
					h.Key = key
				}
				enc := AppendHeader(nil, h)
				if len(enc) != h.Size() {
					t.Fatalf("%+v: encoded %d bytes, Size() = %d", h, len(enc), h.Size())
				}
				got, n, err := Decode(enc)
				if err != nil || n != len(enc) || got != h {
					t.Fatalf("Decode(AppendHeader(%+v)) = %+v, %d, %v", h, got, n, err)
				}
			}
		}
	}
}

func TestHeaderSizes(t *testing.T) {
	tests := []struct {
		length uint64
		masked bool
		size   int
	}{
		{0, false, 2}, {125, false, 2}, {126, false, 4}, {0xFFFF, false, 4},
		{0x10000, false, 10}, {MaxLength, false, 10},
		{0, true, 6}, {126, true, 8}, {0x10000, true, 14},
	}
	for _, tt := range tests {
		if got := (Header{Length: tt.length, Masked: tt.masked}).Size(); got != tt.size {
			t.Errorf("Size(len=%d, masked=%v) = %d, want %d", tt.length, tt.masked, got, tt.size)
		}
	}
}

func TestDecodeKnownBytes(t *testing.T) {
	// Examples from RFC 6455 §5.7.
	tests := []struct {
		name string
		in   []byte
		want Header
		n    int
	}{
		{"unmasked text", []byte{0x81, 0x05}, Header{Fin: true, Opcode: Text, Length: 5}, 2},
		{"masked text", []byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d}, Header{Fin: true, Opcode: Text, Masked: true, Key: [4]byte{0x37, 0xfa, 0x21, 0x3d}, Length: 5}, 6},
		{"first fragment", []byte{0x01, 0x03}, Header{Opcode: Text, Length: 3}, 2},
		{"last fragment", []byte{0x80, 0x02}, Header{Fin: true, Opcode: Continuation, Length: 2}, 2},
		{"ping", []byte{0x89, 0x05}, Header{Fin: true, Opcode: Ping, Length: 5}, 2},
		{"256 bytes binary", []byte{0x82, 0x7E, 0x01, 0x00}, Header{Fin: true, Opcode: Binary, Length: 256}, 4},
		{"64KiB binary", []byte{0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0}, Header{Fin: true, Opcode: Binary, Length: 65536}, 10},
		{"compressed", []byte{0xC1, 0x07}, Header{Fin: true, RSV1: true, Opcode: Text, Length: 7}, 2},
		{"trailing payload ignored", []byte{0x81, 0x02, 'h', 'i'}, Header{Fin: true, Opcode: Text, Length: 2}, 2},
	}
	for _, tt := range tests {
		got, n, err := Decode(tt.in)
		if err != nil || n != tt.n || got != tt.want {
			t.Errorf("%s: Decode = %+v, %d, %v; want %+v, %d", tt.name, got, n, err, tt.want, tt.n)
		}
	}
}

func TestDecodeIncompleteAtEveryPrefix(t *testing.T) {
	headers := []Header{
		{Fin: true, Opcode: Text, Length: 5},
		{Fin: true, Opcode: Text, Length: 300},
		{Fin: true, Opcode: Binary, Length: 1 << 40},
		{Fin: true, Opcode: Text, Length: 5, Masked: true, Key: [4]byte{1, 2, 3, 4}},
		{Fin: true, Opcode: Binary, Length: 1 << 40, Masked: true, Key: [4]byte{1, 2, 3, 4}},
	}
	for _, h := range headers {
		enc := AppendHeader(nil, h)
		for i := range enc {
			if _, n, err := Decode(enc[:i]); !errors.Is(err, ErrIncomplete) || n != 0 {
				t.Errorf("Decode(%x) = %d, %v; want ErrIncomplete", enc[:i], n, err)
			}
		}
	}
}

func TestDecodeLengthErrors(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"16-bit length 0", []byte{0x82, 0x7E, 0x00, 0x00}, ErrNonMinimalLength},
		{"16-bit length 125", []byte{0x82, 0x7E, 0x00, 0x7D}, ErrNonMinimalLength},
		{"64-bit length 0", []byte{0x82, 0x7F, 0, 0, 0, 0, 0, 0, 0, 0}, ErrNonMinimalLength},
		{"64-bit length 0xFFFF", []byte{0x82, 0x7F, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF}, ErrNonMinimalLength},
		{"64-bit length MSB", []byte{0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0}, ErrLengthMSB},
		{"64-bit length all ones", []byte{0x82, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, ErrLengthMSB},
	}
	for _, tt := range tests {
		if _, n, err := Decode(tt.in); !errors.Is(err, tt.want) || n != 0 {
			t.Errorf("%s: Decode = %d, %v; want %v", tt.name, n, err, tt.want)
		}
	}
}

func TestCheckFromServer(t *testing.T) {
	tests := []struct {
		name    string
		h       Header
		deflate bool
		want    error
	}{
		{"text", Header{Fin: true, Opcode: Text, Length: 10}, false, nil},
		{"binary fragment", Header{Opcode: Binary, Length: 1 << 20}, false, nil},
		{"continuation", Header{Opcode: Continuation, Length: 1 << 20}, false, nil},
		{"ping 125", Header{Fin: true, Opcode: Ping, Length: 125}, false, nil},
		{"pong 0", Header{Fin: true, Opcode: Pong}, false, nil},
		{"close", Header{Fin: true, Opcode: Close, Length: 2}, false, nil},
		{"compressed text", Header{Fin: true, RSV1: true, Opcode: Text, Length: 5}, true, nil},
		{"compressed binary first fragment", Header{RSV1: true, Opcode: Binary, Length: 5}, true, nil},

		{"reserved data opcode 3", Header{Fin: true, Opcode: 3}, false, ErrReservedOpcode},
		{"reserved data opcode 7", Header{Fin: true, Opcode: 7}, false, ErrReservedOpcode},
		{"reserved control opcode B", Header{Fin: true, Opcode: 0xB}, false, ErrReservedOpcode},
		{"reserved control opcode F", Header{Fin: true, Opcode: 0xF}, false, ErrReservedOpcode},
		{"RSV2", Header{Fin: true, RSV2: true, Opcode: Text}, true, ErrReservedBits},
		{"RSV3", Header{Fin: true, RSV3: true, Opcode: Text}, true, ErrReservedBits},
		{"RSV1 without deflate", Header{Fin: true, RSV1: true, Opcode: Text}, false, ErrReservedBits},
		{"RSV1 on continuation", Header{Fin: true, RSV1: true, Opcode: Continuation}, true, ErrReservedBits},
		{"RSV1 on ping", Header{Fin: true, RSV1: true, Opcode: Ping}, true, ErrReservedBits},
		{"masked", Header{Fin: true, Opcode: Text, Masked: true}, false, ErrMasked},
		{"fragmented ping", Header{Opcode: Ping}, false, ErrFragmentedControl},
		{"fragmented close", Header{Opcode: Close, Length: 2}, false, ErrFragmentedControl},
		{"ping 126", Header{Fin: true, Opcode: Ping, Length: 126}, false, ErrControlTooLong},
		{"close 126", Header{Fin: true, Opcode: Close, Length: 126}, false, ErrControlTooLong},
	}
	for _, tt := range tests {
		if err := tt.h.CheckFromServer(tt.deflate); !errors.Is(err, tt.want) {
			t.Errorf("%s: CheckFromServer = %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestAppendHeaderAppends(t *testing.T) {
	prefix := []byte("xyz")
	got := AppendHeader(prefix, Header{Fin: true, Opcode: Text, Length: 1})
	if !bytes.Equal(got, []byte{'x', 'y', 'z', 0x81, 0x01}) {
		t.Errorf("AppendHeader = %x", got)
	}
}

func TestNoAllocs(t *testing.T) {
	buf := make([]byte, 0, MaxHeaderSize)
	h := Header{Fin: true, Opcode: Binary, Masked: true, Key: [4]byte{1, 2, 3, 4}, Length: 1 << 20}
	enc := AppendHeader(nil, h)
	payload := make([]byte, 4096)
	key := [4]byte{1, 2, 3, 4}
	allocs := testing.AllocsPerRun(100, func() {
		buf = AppendHeader(buf[:0], h)
		if _, _, err := Decode(enc); err != nil {
			t.Fatal(err)
		}
		_ = h.CheckFromServer(true)
		Mask(key, 1, payload)
		if _, _, err := ParseClose([]byte{0x03, 0xE8, 'o', 'k'}); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("allocations per run = %v, want 0", allocs)
	}
}

func FuzzFrameHeader(f *testing.F) {
	f.Add([]byte{0x81, 0x05})
	f.Add([]byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d})
	f.Add([]byte{0x82, 0x7E, 0x01, 0x00})
	f.Add([]byte{0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Add([]byte{0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x82, 0x7E, 0x00, 0x05})
	f.Add([]byte{0x09, 0xFE, 0xFF, 0xFF, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, n, err := Decode(b)
		if err != nil {
			if n != 0 || h != (Header{}) {
				t.Fatalf("error %v with non-zero result %+v, %d", err, h, n)
			}
			if errors.Is(err, ErrIncomplete) && len(b) >= MaxHeaderSize {
				t.Fatalf("ErrIncomplete with %d bytes", len(b))
			}
			return
		}
		if n > len(b) || n != h.Size() || h.Length > MaxLength {
			t.Fatalf("Decode(%x) = %+v, %d", b, h, n)
		}
		if enc := AppendHeader(nil, h); !bytes.Equal(enc, b[:n]) {
			t.Fatalf("re-encoding %x gives %x", b[:n], enc)
		}
		_ = h.CheckFromServer(false)
		_ = h.CheckFromServer(true)
	})
}
