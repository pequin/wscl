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

// Package wstest is a scripted WebSocket server for tests. Every accepted
// connection is upgraded and handed to a handler that drives the server
// side frame by frame, including frames a correct server never sends.
package wstest

import (
	"bufio"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/frame"
)

// Config controls the server side of the handshake.
type Config struct {
	// Deflate, if not nil, accepts permessage-deflate with these
	// parameters when the client offers it.
	Deflate *deflate.Params
	// Subprotocol is sent back if the client offered it.
	Subprotocol string
	// Status, if not 0, rejects the upgrade with this status code.
	Status int
	// Body is the body of a rejection.
	Body string
	// TLS, if not nil, makes it a wss server.
	TLS *tls.Config
}

// Server accepts connections on the loopback interface.
type Server struct {
	URL string // ws://127.0.0.1:port/ or wss://

	ln      net.Listener
	cfg     Config
	handler func(*Conn)
	wg      sync.WaitGroup
}

// NewServer starts a server; it stops in t.Cleanup. handler runs for
// every upgraded connection, which is closed when handler returns.
func NewServer(t testing.TB, cfg Config, handler func(*Conn)) *Server {
	t.Helper()
	s, err := Start(cfg, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// Start starts a server outside of a test. Close stops it.
func Start(cfg Config, handler func(*Conn)) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	scheme := "ws://"
	if cfg.TLS != nil {
		scheme, ln = "wss://", tls.NewListener(ln, cfg.TLS)
	}
	s := &Server{
		URL:     scheme + ln.Addr().String() + "/",
		ln:      ln,
		cfg:     cfg,
		handler: handler,
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Close stops accepting and waits for the handlers to return. Handlers
// must end on their own, for example when their connection is closed.
func (s *Server) Close() {
	s.ln.Close()
	s.wg.Wait()
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Go(func() {
			defer c.Close()
			conn, ok := s.upgrade(c)
			if ok {
				s.handler(conn)
			}
		})
	}
}

// AcceptKey computes Sec-WebSocket-Accept for key.
func AcceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func (s *Server) upgrade(c net.Conn) (*Conn, bool) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, false
	}
	if s.cfg.Status != 0 {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			s.cfg.Status, http.StatusText(s.cfg.Status), len(s.cfg.Body), s.cfg.Body)
		return nil, false
	}
	conn := &Conn{Conn: c, Request: req, br: br}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n",
		AcceptKey(req.Header.Get("Sec-WebSocket-Key")))
	if p := s.cfg.Subprotocol; p != "" && strings.Contains(req.Header.Get("Sec-WebSocket-Protocol"), p) {
		fmt.Fprintf(&hdr, "Sec-WebSocket-Protocol: %s\r\n", p)
	}
	if d := s.cfg.Deflate; d != nil && strings.Contains(req.Header.Get("Sec-WebSocket-Extensions"), deflate.Name) {
		ext := deflate.Name
		if d.ClientNoContextTakeover {
			ext += "; client_no_context_takeover"
		}
		if d.ServerNoContextTakeover {
			ext += "; server_no_context_takeover"
		}
		fmt.Fprintf(&hdr, "Sec-WebSocket-Extensions: %s\r\n", ext)
		conn.comp = deflate.NewCompressor(!d.ServerNoContextTakeover)
		conn.decomp = deflate.NewDecompressor(!d.ClientNoContextTakeover)
	}
	hdr.WriteString("\r\n")
	if _, err := io.WriteString(c, hdr.String()); err != nil {
		return nil, false
	}
	_ = c.SetDeadline(time.Time{})
	return conn, true
}

// Frame is one frame as it travels on the wire, unmasked.
type Frame struct {
	Fin     bool
	RSV1    bool
	Opcode  frame.Opcode
	Payload []byte
}

// Conn is the server side of one connection.
type Conn struct {
	net.Conn
	Request *http.Request
	br      *bufio.Reader
	comp    *deflate.Compressor
	decomp  *deflate.Decompressor
	wmu     sync.Mutex

	part     *Message // a fragmented message being read
	partRSV1 bool
}

// Compressed reports whether permessage-deflate was negotiated.
func (c *Conn) Compressed() bool { return c.comp != nil }

// ErrUnmasked reports a client frame without a mask.
var ErrUnmasked = errors.New("wstest: client frame is not masked")

// ReadFrame reads one client frame and unmasks it.
func (c *Conn) ReadFrame() (Frame, error) {
	b, err := c.br.Peek(2)
	if err != nil {
		return Frame{}, err
	}
	need := 2 + 4
	switch b[1] & 0x7F {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	if b, err = c.br.Peek(need); err != nil {
		return Frame{}, err
	}
	h, n, err := frame.Decode(b)
	if err != nil {
		return Frame{}, err
	}
	if !h.Masked {
		return Frame{}, ErrUnmasked
	}
	_, _ = c.br.Discard(n)
	p := make([]byte, h.Length)
	if _, err := io.ReadFull(c.br, p); err != nil {
		return Frame{}, err
	}
	frame.Mask(h.Key, 0, p)
	return Frame{Fin: h.Fin, RSV1: h.RSV1, Opcode: h.Opcode, Payload: p}, nil
}

// Message is a reassembled client message or a control frame.
type Message struct {
	Opcode  frame.Opcode
	Payload []byte
	Frames  int // the number of data frames
}

// ReadMessage reads the next control frame or a whole data message.
// A control frame between fragments is returned at once; the fragments
// read so far are kept for the next call.
func (c *Conn) ReadMessage() (Message, error) {
	for {
		f, err := c.ReadFrame()
		if err != nil {
			return Message{}, err
		}
		if f.Opcode.IsControl() {
			return Message{Opcode: f.Opcode, Payload: f.Payload, Frames: 1}, nil
		}
		switch {
		case f.Opcode != frame.Continuation && c.part != nil:
			return Message{}, errors.New("wstest: new message in the middle of a fragmented one")
		case f.Opcode == frame.Continuation && c.part == nil:
			return Message{}, errors.New("wstest: continuation without a message")
		case f.Opcode != frame.Continuation:
			c.part = &Message{Opcode: f.Opcode}
			c.partRSV1 = f.RSV1
		}
		c.part.Payload = append(c.part.Payload, f.Payload...)
		c.part.Frames++
		if !f.Fin {
			continue
		}
		m := *c.part
		c.part = nil
		if c.partRSV1 {
			if c.decomp == nil {
				return Message{}, errors.New("wstest: RSV1 without permessage-deflate")
			}
			if m.Payload, err = c.decomp.Decompress(nil, m.Payload); err != nil {
				return Message{}, err
			}
		}
		return m, nil
	}
}

// WriteFrame writes one unmasked frame.
func (c *Conn) WriteFrame(f Frame) error {
	b := frame.AppendHeader(nil, frame.Header{Fin: f.Fin, RSV1: f.RSV1, Opcode: f.Opcode, Length: uint64(len(f.Payload))})
	return c.WriteRaw(append(b, f.Payload...))
}

// WriteRaw writes bytes as they are.
func (c *Conn) WriteRaw(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.Conn.Write(b)
	return err
}

// WriteMessage writes a single-frame message, compressed if deflate was
// negotiated and compress is set.
func (c *Conn) WriteMessage(op frame.Opcode, p []byte, compress bool) error {
	f := Frame{Fin: true, Opcode: op, Payload: p}
	if compress {
		f.Payload, f.RSV1 = c.comp.Compress(nil, p), true
	}
	return c.WriteFrame(f)
}

// WriteClose writes a Close frame with code and reason; code 0 sends an
// empty payload.
func (c *Conn) WriteClose(code uint16, reason string) error {
	var p []byte
	if code != 0 {
		p = frame.AppendClose(nil, code, reason)
	}
	return c.WriteFrame(Frame{Fin: true, Opcode: frame.Close, Payload: p})
}

// ExpectClose reads until a Close frame and returns its code and reason.
// Data and other control frames before it are skipped.
func (c *Conn) ExpectClose() (uint16, string, error) {
	for {
		m, err := c.ReadMessage()
		if err != nil {
			return 0, "", err
		}
		if m.Opcode == frame.Close {
			code, reason, err := frame.ParseClose(m.Payload)
			return code, string(reason), err
		}
	}
}

// Drain reads and discards frames until the connection fails.
func (c *Conn) Drain() {
	_, _ = io.Copy(io.Discard, c.br)
}
