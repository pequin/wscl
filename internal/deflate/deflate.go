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
	"errors"
	"fmt"
	"io"
	"slices"
)

// MinCompressSize is the smallest outbound message that is compressed;
// smaller messages are sent with RSV1 = 0.
const MinCompressSize = 512

// windowSize is the LZ77 window of DEFLATE (15 bits).
const windowSize = 1 << 15

// syncTail is the empty stored block that ends a sync flush. The sender
// removes it from every compressed message (RFC 7692 §7.2.1).
var syncTail = []byte{0x00, 0x00, 0xff, 0xff}

// inflateTail is appended to every received message before inflating: the
// removed sync tail, then an empty final block. With it a complete message
// ends in io.EOF, while a truncated one fails with io.ErrUnexpectedEOF.
var inflateTail = []byte{0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff}

// ErrCorrupt reports compressed data that cannot be inflated. The connection
// must be failed with code 1002.
var ErrCorrupt = errors.New("deflate: corrupt compressed message")

// Compressor compresses outbound messages of one session. It is not safe
// for concurrent use; the session writer owns it.
type Compressor struct {
	fw       *flate.Writer
	out      sliceWriter
	takeover bool
}

// NewCompressor returns a compressor. takeover keeps the LZ77 window across
// messages; pass !Params.ClientNoContextTakeover.
func NewCompressor(takeover bool) *Compressor {
	return &Compressor{takeover: takeover}
}

// Compress appends the compressed payload of msg to dst, without the sync
// tail, and returns the extended slice. Level flate.BestSpeed.
func (c *Compressor) Compress(dst, msg []byte) []byte {
	if c.fw == nil {
		// NewWriter fails only for an invalid level.
		c.fw, _ = flate.NewWriter(&c.out, flate.BestSpeed)
	}
	start := len(dst)
	c.out.b = dst
	_, _ = c.fw.Write(msg) // sliceWriter never fails
	_ = c.fw.Flush()
	out := c.out.b
	c.out.b = nil
	if bytes.HasSuffix(out[start:], syncTail) {
		out = out[:len(out)-len(syncTail)]
	}
	if !c.takeover {
		c.fw.Reset(&c.out)
	}
	return out
}

// Release lets go of the memory that compressing takes, some 0.8 MiB. The
// next message begins without a window. That is always allowed: with
// takeover the sender may refer to earlier messages, but does not have to.
func (c *Compressor) Release() { c.fw = nil }

// Held reports whether there is something to Release.
func (c *Compressor) Held() bool { return c.fw != nil }

// sliceWriter appends everything written to b.
type sliceWriter struct{ b []byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	return len(p), nil
}

// Decompressor inflates inbound messages of one session. It is not safe for
// concurrent use; the session reader owns it.
type Decompressor struct {
	fr       io.ReadCloser
	src      source
	takeover bool
	window   []byte // last output, up to 2×windowSize; the dictionary is its last windowSize bytes
}

// NewDecompressor returns a decompressor. takeover keeps the server's LZ77
// window across messages; pass !Params.ServerNoContextTakeover.
func NewDecompressor(takeover bool) *Decompressor {
	return &Decompressor{takeover: takeover}
}

// Decompress appends the inflated payload of one whole compressed message
// to dst and returns the extended slice. The size of the result is not
// limited (D15). On error dst is returned unchanged and, with context
// takeover, the decompressor must not be used again.
func (d *Decompressor) Decompress(dst, payload []byte) ([]byte, error) {
	d.src = source{data: payload, tail: inflateTail}
	var dict []byte
	if d.takeover {
		dict = d.window[max(0, len(d.window)-windowSize):]
	}
	if d.fr == nil {
		d.fr = flate.NewReaderDict(&d.src, dict)
	} else {
		_ = d.fr.(flate.Resetter).Reset(&d.src, dict) // never fails
	}

	start := len(dst)
	dst = slices.Grow(dst, max(2*len(payload), 512))
	for {
		if len(dst) == cap(dst) {
			dst = slices.Grow(dst, max(len(dst)-start, 512))
		}
		n, err := d.fr.Read(dst[len(dst):cap(dst)])
		dst = dst[:len(dst)+n]
		if err == io.EOF {
			// The sender may end a block with BFINAL (RFC 7692 §7.2.3.4) and
			// go on after it: a new stream begins there.
			if !d.src.inPayload() {
				break
			}
			_ = d.fr.(flate.Resetter).Reset(&d.src, lastWindow(dict, dst[start:]))
			continue
		}
		if err != nil {
			return dst[:start], fmt.Errorf("%w: %w", ErrCorrupt, err)
		}
	}
	if d.takeover {
		d.remember(dst[start:])
	}
	return dst, nil
}

// lastWindow returns the last windowSize bytes of dict followed by out.
func lastWindow(dict, out []byte) []byte {
	if len(out) >= windowSize {
		return out[len(out)-windowSize:]
	}
	w := slices.Concat(dict, out)
	return w[max(0, len(w)-windowSize):]
}

// remember appends out to the window, keeping at least its last windowSize
// bytes and at most 2×windowSize, so that sliding is amortized.
func (d *Decompressor) remember(out []byte) {
	if len(out) >= windowSize {
		d.window = append(d.window[:0], out[len(out)-windowSize:]...)
		return
	}
	if d.window == nil {
		d.window = make([]byte, 0, 2*windowSize)
	}
	if len(d.window)+len(out) > 2*windowSize {
		keep := windowSize - len(out)
		d.window = d.window[:copy(d.window, d.window[len(d.window)-keep:])]
	}
	d.window = append(d.window, out...)
}

// source feeds the payload and then the tail to the inflater. It implements
// io.ByteReader, so flate reads it directly without a bufio.Reader.
type source struct {
	data, tail []byte
}

// inPayload reports whether a part of the payload has not been read. The tail
// is always read to its end, so what is left is never the tail.
func (s *source) inPayload() bool { return len(s.data) > 0 }

func (s *source) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		s.data, s.tail = s.tail, nil
		if len(s.data) == 0 {
			return 0, io.EOF
		}
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

func (s *source) ReadByte() (byte, error) {
	if len(s.data) == 0 {
		s.data, s.tail = s.tail, nil
		if len(s.data) == 0 {
			return 0, io.EOF
		}
	}
	c := s.data[0]
	s.data = s.data[1:]
	return c, nil
}
