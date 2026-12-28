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
	"encoding/binary"
	"errors"
	"testing"
	"unicode/utf8"
)

func TestValidCloseCode(t *testing.T) {
	for code := 0; code <= 0xFFFF; code++ {
		want := (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999)
		if got := ValidCloseCode(uint16(code)); got != want {
			t.Errorf("ValidCloseCode(%d) = %v", code, got)
		}
	}
	// Codes Autobahn case 7.9 expects to be rejected.
	for _, code := range []uint16{0, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535} {
		if ValidCloseCode(code) {
			t.Errorf("ValidCloseCode(%d) = true", code)
		}
	}
}

func TestParseClose(t *testing.T) {
	tests := []struct {
		name   string
		in     []byte
		code   uint16
		reason string
		err    error
	}{
		{"empty", nil, NoStatus, "", nil},
		{"code only", []byte{0x03, 0xE8}, 1000, "", nil},
		{"code and reason", []byte{0x0F, 0xA1, 'b', 'y', 'e'}, 4001, "bye", nil},
		{"utf-8 reason", append([]byte{0x03, 0xE9}, "пока"...), 1001, "пока", nil},
		{"one byte", []byte{0x03}, 0, "", ErrCloseLength},
		{"code 1005", []byte{0x03, 0xED}, 1005, "", ErrCloseCode},
		{"code 999 with a reason", []byte{0x03, 0xE7, 'x'}, 999, "x", ErrCloseCode},
		{"invalid utf-8", []byte{0x03, 0xE8, 0xCE, 0xBA, 0xE1, 0xBD}, 0, "", ErrCloseReason},
		{"surrogate", []byte{0x03, 0xE8, 0xED, 0xA0, 0x80}, 0, "", ErrCloseReason},
	}
	for _, tt := range tests {
		code, reason, err := ParseClose(tt.in)
		if !errors.Is(err, tt.err) || code != tt.code || string(reason) != tt.reason {
			t.Errorf("%s: ParseClose = %d, %q, %v; want %d, %q, %v", tt.name, code, reason, err, tt.code, tt.reason, tt.err)
		}
	}
}

func TestAppendClose(t *testing.T) {
	got := AppendClose([]byte{0xFF}, 1000, "ok")
	if want := []byte{0xFF, 0x03, 0xE8, 'o', 'k'}; !bytes.Equal(got, want) {
		t.Errorf("AppendClose = %x, want %x", got, want)
	}
}

func FuzzClosePayload(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x03})
	f.Add([]byte{0x03, 0xE8, 'o', 'k'})
	f.Add([]byte{0x03, 0xED})
	f.Add([]byte{0x03, 0xE8, 0xFF})
	f.Fuzz(func(t *testing.T, p []byte) {
		code, reason, err := ParseClose(p)
		switch {
		case len(p) == 0:
			if err != nil || code != NoStatus || len(reason) != 0 {
				t.Fatalf("empty payload: %d, %q, %v", code, reason, err)
			}
		case len(p) == 1:
			if !errors.Is(err, ErrCloseLength) {
				t.Fatalf("1-byte payload accepted: %v", err)
			}
		case !ValidCloseCode(binary.BigEndian.Uint16(p)):
			if !errors.Is(err, ErrCloseCode) {
				t.Fatalf("invalid code accepted: %v", err)
			}
		case !utf8.Valid(p[2:]):
			if !errors.Is(err, ErrCloseReason) {
				t.Fatalf("invalid reason accepted: %v", err)
			}
		default:
			if err != nil {
				t.Fatalf("valid payload rejected: %v", err)
			}
			if got := AppendClose(nil, code, string(reason)); !bytes.Equal(got, p) {
				t.Fatalf("round trip %x → %x", p, got)
			}
		}
	})
}
