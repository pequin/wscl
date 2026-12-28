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

// Package frame encodes and decodes RFC 6455 frame headers, masks payloads
// and handles Close frame payloads. It does no I/O and keeps no state: the
// reader and writer of a session own the buffers, so every function here works
// on byte slices and never allocates.
package frame

import (
	"encoding/binary"
	"errors"
)

// Opcode is the frame type (RFC 6455 §5.2).
type Opcode byte

// Defined opcodes. All other values are reserved.
const (
	Continuation Opcode = 0x0
	Text         Opcode = 0x1
	Binary       Opcode = 0x2
	Close        Opcode = 0x8
	Ping         Opcode = 0x9
	Pong         Opcode = 0xA
)

// IsControl reports whether op is in the control range 0x8–0xF
// (RFC 6455 §5.5), including the reserved control opcodes.
func (op Opcode) IsControl() bool { return op&0x8 != 0 }

// IsReserved reports whether op is not one of the six defined opcodes.
func (op Opcode) IsReserved() bool {
	switch op {
	case Continuation, Text, Binary, Close, Ping, Pong:
		return false
	}
	return true
}

const (
	// MaxHeaderSize is the largest encoded header: 2 bytes, an 8-byte
	// extended length and a 4-byte masking key.
	MaxHeaderSize = 14

	// MaxControlPayload is the largest payload of a control frame.
	MaxControlPayload = 125

	// MaxLength is the largest payload length a header can carry: the most
	// significant bit of the 64-bit length must be 0.
	MaxLength = 1<<63 - 1
)

const (
	finBit  = 0x80
	rsv1Bit = 0x40
	rsv2Bit = 0x20
	rsv3Bit = 0x10
	maskBit = 0x80
	len16   = 126
	len64   = 127
)

// Header is a decoded frame header.
type Header struct {
	Fin    bool
	RSV1   bool // "compressed" bit of permessage-deflate (RFC 7692 §6)
	RSV2   bool
	RSV3   bool
	Opcode Opcode
	Masked bool
	Key    [4]byte // masking key; meaningful only when Masked
	Length uint64  // payload length; at most MaxLength
}

// Encoding errors returned by Decode.
var (
	// ErrIncomplete means b holds only a prefix of the header; read more
	// bytes and call Decode again. It is the only non-fatal error.
	ErrIncomplete = errors.New("frame: incomplete header")

	// ErrLengthMSB: the most significant bit of the 64-bit length is set
	// (RFC 6455 §5.2).
	ErrLengthMSB = errors.New("frame: most significant bit of 64-bit length is set")

	// ErrNonMinimalLength: the length is not encoded in the minimal number
	// of bytes (RFC 6455 §5.2).
	ErrNonMinimalLength = errors.New("frame: payload length is not minimally encoded")
)

// Rule violations returned by CheckFromServer.
var (
	ErrReservedOpcode    = errors.New("frame: reserved opcode")
	ErrReservedBits      = errors.New("frame: reserved bit set")
	ErrMasked            = errors.New("frame: masked frame from server")
	ErrFragmentedControl = errors.New("frame: fragmented control frame")
	ErrControlTooLong    = errors.New("frame: control frame payload exceeds 125 bytes")
)

// Decode decodes the header at the start of b and returns it together with
// its encoded size. If b holds only a prefix of a header, Decode returns
// ErrIncomplete. Decode checks only the encoding of the length; the protocol
// rules that depend on the direction and the negotiated extensions are
// checked by CheckFromServer.
func Decode(b []byte) (Header, int, error) {
	if len(b) < 2 {
		return Header{}, 0, ErrIncomplete
	}
	b0, b1 := b[0], b[1]
	h := Header{
		Fin:    b0&finBit != 0,
		RSV1:   b0&rsv1Bit != 0,
		RSV2:   b0&rsv2Bit != 0,
		RSV3:   b0&rsv3Bit != 0,
		Opcode: Opcode(b0 & 0x0F),
		Masked: b1&maskBit != 0,
	}
	n := 2
	switch l := b1 & 0x7F; l {
	case len16:
		if len(b) < 4 {
			return Header{}, 0, ErrIncomplete
		}
		v := binary.BigEndian.Uint16(b[2:])
		if v < len16 {
			return Header{}, 0, ErrNonMinimalLength
		}
		h.Length = uint64(v)
		n = 4
	case len64:
		if len(b) < 10 {
			return Header{}, 0, ErrIncomplete
		}
		v := binary.BigEndian.Uint64(b[2:])
		if v > MaxLength {
			return Header{}, 0, ErrLengthMSB
		}
		if v <= 0xFFFF {
			return Header{}, 0, ErrNonMinimalLength
		}
		h.Length = v
		n = 10
	default:
		h.Length = uint64(l)
	}
	if h.Masked {
		if len(b) < n+4 {
			return Header{}, 0, ErrIncomplete
		}
		copy(h.Key[:], b[n:n+4])
		n += 4
	}
	return h, n, nil
}

// Size returns the encoded size of h.
func (h Header) Size() int {
	n := 2
	switch {
	case h.Length > 0xFFFF:
		n += 8
	case h.Length >= len16:
		n += 2
	}
	if h.Masked {
		n += 4
	}
	return n
}

// AppendHeader appends the encoding of h to dst, using the minimal length
// encoding, and returns the extended slice. h.Length must not exceed
// MaxLength.
func AppendHeader(dst []byte, h Header) []byte {
	b0 := byte(h.Opcode & 0x0F)
	if h.Fin {
		b0 |= finBit
	}
	if h.RSV1 {
		b0 |= rsv1Bit
	}
	if h.RSV2 {
		b0 |= rsv2Bit
	}
	if h.RSV3 {
		b0 |= rsv3Bit
	}
	var b1 byte
	if h.Masked {
		b1 = maskBit
	}
	switch {
	case h.Length > 0xFFFF:
		dst = append(dst, b0, b1|len64)
		dst = binary.BigEndian.AppendUint64(dst, h.Length)
	case h.Length >= len16:
		dst = append(dst, b0, b1|len16)
		dst = binary.BigEndian.AppendUint16(dst, uint16(h.Length))
	default:
		dst = append(dst, b0, b1|byte(h.Length))
	}
	if h.Masked {
		dst = append(dst, h.Key[:]...)
	}
	return dst
}

// CheckFromServer checks the rules a client applies to every frame received
// from the server (RFC 6455 §5.1, §5.2, §5.5; RFC 7692 §6.1). deflate reports
// whether permessage-deflate was negotiated for the session. Any error means
// the connection must be failed with code 1002.
//
// Rules about the sequence of frames (a continuation without a started
// message, a new data frame in the middle of a fragmented one) need the
// reader's state and are checked there.
func (h Header) CheckFromServer(deflate bool) error {
	switch {
	case h.Opcode.IsReserved():
		return ErrReservedOpcode
	case h.RSV2 || h.RSV3:
		return ErrReservedBits
	case h.RSV1 && (!deflate || (h.Opcode != Text && h.Opcode != Binary)):
		// RSV1 marks a compressed message and is allowed only on its first
		// frame; continuation and control frames never carry it.
		return ErrReservedBits
	case h.Masked:
		return ErrMasked
	case h.Opcode.IsControl() && !h.Fin:
		return ErrFragmentedControl
	case h.Opcode.IsControl() && h.Length > MaxControlPayload:
		return ErrControlTooLong
	}
	return nil
}
