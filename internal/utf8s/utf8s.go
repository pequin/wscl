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

// Package utf8s validates UTF-8 that arrives in pieces, such as a text
// message split into frames or decompressed in chunks.
//
// The validator fails fast (RFC 6455 §8.1): Write reports an error on the
// first byte after which the stream can no longer become valid, even when a
// multi-byte sequence is split between two calls. Validity is the same as
// utf8.Valid: no overlong forms, no surrogates, nothing above U+10FFFF.
package utf8s

import "encoding/binary"

// Validator states. accept is a rune boundary; the others wait for
// continuation bytes; reject is sticky.
const (
	accept  uint8 = iota
	need1         // 1 more byte: 80–BF
	need2         // 2 more bytes, next 80–BF
	need3         // 3 more bytes, next 80–BF
	afterE0       // E0: next A0–BF (no overlong), then 1 more
	afterED       // ED: next 80–9F (no surrogates), then 1 more
	afterF0       // F0: next 90–BF (no overlong), then 2 more
	afterF4       // F4: next 80–8F (≤ U+10FFFF), then 2 more
	reject
)

// cont describes the allowed range of the next byte in a waiting state and
// the state that follows it (Unicode Table 3-7, well-formed byte sequences).
var cont = [reject]struct{ lo, hi, next uint8 }{
	need1:   {0x80, 0xBF, accept},
	need2:   {0x80, 0xBF, need1},
	need3:   {0x80, 0xBF, need2},
	afterE0: {0xA0, 0xBF, need1},
	afterED: {0x80, 0x9F, need1},
	afterF0: {0x90, 0xBF, need2},
	afterF4: {0x80, 0x8F, need2},
}

// lead maps the first byte of a sequence to the next state.
var lead = func() (t [256]uint8) {
	for b := range t {
		switch {
		case b < 0x80:
			t[b] = accept
		case b >= 0xC2 && b <= 0xDF:
			t[b] = need1
		case b == 0xE0:
			t[b] = afterE0
		case b == 0xED:
			t[b] = afterED
		case b >= 0xE1 && b <= 0xEF:
			t[b] = need2
		case b == 0xF0:
			t[b] = afterF0
		case b >= 0xF1 && b <= 0xF3:
			t[b] = need3
		case b == 0xF4:
			t[b] = afterF4
		default: // 80–C1, F5–FF
			t[b] = reject
		}
	}
	return t
}()

// Validator checks a UTF-8 stream piece by piece. The zero value is ready to
// use and is at the start of a stream.
type Validator struct {
	state uint8
}

// Write feeds the next piece of the stream and reports whether the stream is
// still a prefix of valid UTF-8. Once Write returns false, the validator
// stays invalid until Reset.
func (v *Validator) Write(p []byte) bool {
	s := v.state
	if s == reject {
		return false
	}
	for i := 0; i < len(p); {
		if s == accept {
			// Skip ASCII 8 bytes at a time.
			for i+8 <= len(p) && binary.LittleEndian.Uint64(p[i:])&0x8080808080808080 == 0 {
				i += 8
			}
			if i == len(p) {
				break
			}
			s = lead[p[i]]
			i++
			if s == reject {
				v.state = reject
				return false
			}
			continue
		}
		c, r := p[i], cont[s]
		if c < r.lo || c > r.hi {
			v.state = reject
			return false
		}
		s = r.next
		i++
	}
	v.state = s
	return true
}

// Complete reports whether the stream written so far is valid UTF-8 that
// ends on a rune boundary. Call it at the end of a message.
func (v *Validator) Complete() bool { return v.state == accept }

// Reset prepares the validator for a new stream.
func (v *Validator) Reset() { v.state = accept }
