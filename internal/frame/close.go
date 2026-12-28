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
	"encoding/binary"
	"errors"
	"unicode/utf8"
)

// NoStatus is the code reported for a Close frame without a payload
// (RFC 6455 §7.1.5). It never appears on the wire.
const NoStatus = 1005

// MaxCloseReason is the largest reason that fits in a Close frame next to
// the 2-byte code.
const MaxCloseReason = MaxControlPayload - 2

// Close payload errors returned by ParseClose.
var (
	// ErrCloseLength: the payload is exactly 1 byte long (RFC 6455 §5.5.1).
	// The connection must be failed with code 1002.
	ErrCloseLength = errors.New("frame: close payload of 1 byte")

	// ErrCloseCode: the code is not allowed on the wire (RFC 6455 §7.4).
	// The connection must be failed with code 1002.
	ErrCloseCode = errors.New("frame: invalid close code")

	// ErrCloseReason: the reason is not valid UTF-8 (RFC 6455 §5.5.1).
	// The connection must be failed with code 1007.
	ErrCloseReason = errors.New("frame: close reason is not valid UTF-8")
)

// ValidCloseCode reports whether code may appear in a Close frame on the
// wire: 1000–1003, 1007–1014 and 3000–4999. 1004 is reserved, 1005, 1006 and
// 1015 are local-only, 1016–2999 are reserved for future RFCs.
func ValidCloseCode(code uint16) bool {
	return (code >= 1000 && code <= 1003) ||
		(code >= 1007 && code <= 1014) ||
		(code >= 3000 && code <= 4999)
}

// ParseClose parses the payload of a received Close frame. An empty payload
// yields NoStatus and an empty reason. The returned reason aliases p. With
// ErrCloseCode the code and the reason are returned as they are, unchecked:
// what the server meant is worth knowing even in a wrong form.
func ParseClose(p []byte) (code uint16, reason []byte, err error) {
	switch len(p) {
	case 0:
		return NoStatus, nil, nil
	case 1:
		return 0, nil, ErrCloseLength
	}
	code = binary.BigEndian.Uint16(p)
	if !ValidCloseCode(code) {
		return code, p[2:], ErrCloseCode
	}
	reason = p[2:]
	if !utf8.Valid(reason) {
		return 0, nil, ErrCloseReason
	}
	return code, reason, nil
}

// AppendClose appends a Close payload with code and reason to dst. The
// caller guarantees that code is valid and that reason is valid UTF-8 of at
// most MaxCloseReason bytes.
func AppendClose(dst []byte, code uint16, reason string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, code)
	return append(dst, reason...)
}
