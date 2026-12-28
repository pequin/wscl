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

package wscl

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/handshake"
	"github.com/pequin/wscl/internal/utf8s"
)

// session is one connection: a reader goroutine, a writer goroutine and
// the closing state machine (architecture §7).
type session struct {
	ws       *WebSocket
	conn     net.Conn
	br       *bufio.Reader
	info     Info
	deflate  bool
	comp     *deflate.Compressor
	decomp   *deflate.Decompressor
	maxFrame int

	mu            sync.Mutex
	closing       bool   // any closing has started
	boundary      uint64 // D19: the writer sends only messages below it
	sendClose     bool   // a Close frame must be sent
	immediate     bool   // send Close without finishing the queue (remote Close, failure)
	closeCode     uint16 // 0: Close without a payload
	closeReason   string
	closeQueued   bool // the writer has started writing Close: no frame after it (D21)
	closeSent     bool // our Close was written
	closeReceived bool // the server's Close was read
	failing       bool // a protocol failure: close TCP after our Close

	// D28: automatic Pongs, a ring of pongQueue payloads.
	pongs     [pongQueue][frame.MaxControlPayload]byte
	pongLens  [pongQueue]uint8
	pongHead  int // the oldest pending Pong
	pongCount int

	shut     bool  // the socket was closed by us
	timedOut bool  // CloseTimeout fired
	reason   error // Wait result; first wins
	ioErr    error // first I/O error, for Disconnect
	protoErr error // first protocol violation, for Disconnect
	timer    *time.Timer

	kick         chan struct{} // wakes the writer for a Pong or a Close
	closingCh    chan struct{} // closed when local closing starts or a write fails: no inbound limit (D12)
	abortCh      chan struct{} // closed on shutdown: stop waiting
	dead         chan struct{} // closed after both goroutines exited and the socket is closed
	drained      chan struct{} // closed by the dispatcher after the session's last callback
	alive        atomic.Int32
	closingOnce  sync.Once
	shutdownOnce sync.Once
}

func newSession(ws *WebSocket, res *handshake.Result) *session {
	s := &session{
		ws:        ws,
		conn:      res.Conn,
		br:        res.Reader,
		deflate:   res.Compressed,
		maxFrame:  ws.cfg.maxFrameSize,
		boundary:  noBoundary,
		kick:      make(chan struct{}, 1),
		closingCh: make(chan struct{}),
		abortCh:   make(chan struct{}),
		dead:      make(chan struct{}),
		drained:   make(chan struct{}),
	}
	s.info = Info{
		Subprotocol:    res.Subprotocol,
		ResponseHeader: res.Header,
		LocalAddr:      res.Conn.LocalAddr(),
		RemoteAddr:     res.Conn.RemoteAddr(),
	}
	if res.Compressed {
		s.comp = deflate.NewCompressor(!res.Deflate.ClientNoContextTakeover)
		s.decomp = deflate.NewDecompressor(!res.Deflate.ServerNoContextTakeover)
		s.info.Compression = Compression{
			Enabled:               true,
			ClientContextTakeover: !res.Deflate.ClientNoContextTakeover,
			ServerContextTakeover: !res.Deflate.ServerNoContextTakeover,
		}
	}
	return s
}

func (s *session) start() {
	s.alive.Store(2)
	go s.reader()
	go s.writer()
}

func (s *session) isDead() bool { return closed(s.dead) }

func (s *session) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

// beginClosing marks the session as closing and arms CloseTimeout. It is
// called with s.mu held.
func (s *session) beginClosing() {
	if s.closing {
		return
	}
	s.closing = true
	s.ws.connected.Store(false)
	s.timer = time.AfterFunc(s.ws.cfg.closeTimeout, func() {
		s.mu.Lock()
		if s.shut {
			s.mu.Unlock()
			return // the session already ended
		}
		s.timedOut = true
		s.mu.Unlock()
		s.shutdown()
	})
}

// setReason records the Wait result if none is set yet. s.mu held.
func (s *session) setReason(err error) {
	if s.reason == nil {
		s.reason = err
	}
}

// closeLocal starts Disconnect (D19).
func (s *session) closeLocal(code uint16, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return // repeated or concurrent: wait for the same end
	}
	s.setReason(ErrClosed)
	s.beginClosing()
	s.boundary = s.ws.out.mark()
	s.sendClose = true
	s.closeCode, s.closeReason = code, reason
	s.unlimit()
	signal(s.kick)
}

// abort closes the socket without the closing handshake.
func (s *session) abort() {
	s.mu.Lock()
	s.closing = true
	s.setReason(ErrClosed)
	s.ws.connected.Store(false)
	s.mu.Unlock()
	s.shutdown()
}

// fail closes the session because the server violated the protocol: send
// Close with code, then close TCP.
func (s *session) fail(code uint16, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setReason(err)
	if s.protoErr == nil {
		s.protoErr = err
	}
	s.beginClosing()
	s.failing = true
	if !s.closeQueued {
		s.sendClose, s.immediate = true, true
		s.closeCode, s.closeReason = code, ""
	}
	signal(s.kick)
}

// ioFail records an I/O error and closes the socket.
func (s *session) ioFail(err error) {
	s.mu.Lock()
	if s.shut {
		s.mu.Unlock()
		return // the error is a consequence of our own close
	}
	if s.ioErr == nil {
		s.ioErr = err
	}
	s.closing = true
	s.setReason(fmt.Errorf("%w: %w", ErrConnectionLost, s.ioErr))
	s.ws.connected.Store(false)
	s.mu.Unlock()
	s.shutdown()
}

// lastWords is how long the reader goes on after a write has failed.
const lastWords = time.Second

// writeFail handles a failed write. A server that turns a client away sends
// the reason, a message and a Close, and closes TCP. If the client is
// writing at that moment, the write fails first, while the reason is already
// here and not read yet. So the writer only stops, and the reader ends the
// session: with the server's Close, or with this error.
func (s *session) writeFail(err error) {
	s.mu.Lock()
	if s.shut {
		s.mu.Unlock()
		return // the error is a consequence of our own close
	}
	if s.ioErr == nil {
		s.ioErr = err
	}
	s.beginClosing()
	s.closeQueued = true // nothing can be sent any more
	s.mu.Unlock()
	s.unlimit()
	if s.conn.SetReadDeadline(time.Now().Add(lastWords)) != nil {
		s.ioFail(err)
	}
}

// unlimit lets the reader go on when the inbound queue is full (D12).
func (s *session) unlimit() {
	s.closingOnce.Do(func() { close(s.closingCh) })
}

// shutdown closes the socket once and releases goroutines that wait.
func (s *session) shutdown() {
	s.shutdownOnce.Do(func() {
		s.mu.Lock()
		s.shut = true
		s.mu.Unlock()
		close(s.abortCh)
		s.conn.Close()
	})
}

// exit is called by the reader and the writer; the last one finishes the
// session.
func (s *session) exit() {
	if s.alive.Add(-1) != 0 {
		return
	}
	s.shutdown()
	s.mu.Lock()
	if s.timer != nil {
		s.timer.Stop()
	}
	if s.ioErr != nil { // CloseTimeout came before the reader's end
		s.setReason(fmt.Errorf("%w: %w", ErrConnectionLost, s.ioErr))
	}
	s.setReason(ErrConnectionLost) // never reached in practice: every exit path sets a reason
	s.mu.Unlock()
	s.ws.connected.Store(false)
	s.ws.out.release()
	close(s.dead)
	s.ws.in.end(func() { close(s.drained) })
}

// waitResult is the result of Wait. Valid after dead.
func (s *session) waitResult() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

// disconnectResult is the result of Disconnect. Valid after dead.
func (s *session) disconnectResult() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.timedOut:
		return ErrTimeout
	case s.closeReceived:
		// The server ended the exchange; an echo that failed because the
		// server closed TCP right after its Close does not matter.
		return nil
	case s.ioErr != nil:
		return fmt.Errorf("%w: %w", ErrConnectionLost, s.ioErr)
	case s.protoErr != nil:
		return fmt.Errorf("%w: %w", ErrConnectionLost, s.protoErr)
	}
	return ErrConnectionLost
}

// ---------------------------------------------------------------- writer

// outFrame is the data message being sent.
type outFrame struct {
	active  bool
	op      frame.Opcode
	rsv1    bool
	payload []byte // the original or the compressed payload
	off     int
	started bool
}

func (s *session) writer() {
	defer s.exit()
	q := s.ws.out
	buf := make([]byte, 0, frame.MaxHeaderSize+s.maxFrame)
	var compBuf []byte
	var cur outFrame
	var pong [frame.MaxControlPayload]byte

	// idle runs while the compressor is held and not used.
	idle := time.NewTimer(0)
	idle.Stop()
	defer idle.Stop()

	for {
		s.mu.Lock()
		// 1. The automatic Pong goes first (D3).
		if s.pongCount > 0 && !s.closeQueued {
			n := copy(pong[:], s.pongs[s.pongHead][:s.pongLens[s.pongHead]])
			s.pongHead = (s.pongHead + 1) % pongQueue
			s.pongCount--
			s.mu.Unlock()
			if !s.writeFrame(&buf, frame.Pong, false, true, pong[:n]) {
				return
			}
			continue
		}
		// 2. Close, once the queue up to the boundary is sent (D19) or at
		// once for a remote Close or a failure (D20).
		if s.sendClose && !s.closeQueued && (s.immediate || (!cur.active && !q.has(s.boundary))) {
			s.closeQueued = true
			var payload []byte
			if s.closeCode != 0 {
				payload = frame.AppendClose(nil, s.closeCode, s.closeReason)
			}
			s.mu.Unlock()
			if !s.writeFrame(&buf, frame.Close, false, true, payload) {
				return
			}
			s.mu.Lock()
			s.closeSent = true
			done := s.closeReceived || s.failing
			s.mu.Unlock()
			if done {
				s.shutdown() // D11: close TCP right after the exchange
			}
			return // nothing may follow Close (D21)
		}
		boundary := s.boundary
		s.mu.Unlock()

		// 3. User control frames overtake data.
		if m, ok := q.peekCtrl(boundary); ok {
			if !s.writeFrame(&buf, m.op, false, true, m.data) {
				return
			}
			q.commitCtrl()
			continue
		}
		// 4. Data, one frame at a time.
		if !cur.active {
			if m, ok := q.peekData(boundary); ok {
				cur = outFrame{active: true, op: m.op, payload: m.data}
				if s.comp != nil && len(m.data) >= deflate.MinCompressSize {
					compBuf = s.comp.Compress(compBuf[:0], m.data)
					cur.payload, cur.rsv1 = compBuf, true
					idle.Reset(s.ws.cfg.compressIdle)
				}
			}
		}
		if cur.active {
			n := min(len(cur.payload)-cur.off, s.maxFrame)
			op := frame.Continuation
			if !cur.started {
				op = cur.op
			}
			fin := cur.off+n == len(cur.payload)
			if !s.writeFrame(&buf, op, cur.rsv1 && !cur.started, fin, cur.payload[cur.off:cur.off+n]) {
				return
			}
			cur.started = true
			cur.off += n
			if fin {
				q.commitData()
				cur = outFrame{}
			}
			continue
		}
		// 5. Nothing to send.
		select {
		case <-q.wake:
		case <-s.kick:
		case <-idle.C:
			s.comp.Release()
			compBuf = nil
		case <-s.abortCh:
			return
		}
	}
}

// pongQueue is how many automatic Pongs wait for the writer (D28). Every
// Ping gets its own Pong while the writer keeps up; beyond that the newest
// Pong is replaced, which RFC 6455 §5.5.3 allows.
const pongQueue = 16

// queuePong queues the Pong for a Ping. The caller holds s.mu.
func (s *session) queuePong(p []byte) {
	i := (s.pongHead + s.pongCount) % pongQueue
	if s.pongCount == pongQueue {
		i = (s.pongHead + pongQueue - 1) % pongQueue // replace the newest
	} else {
		s.pongCount++
	}
	s.pongLens[i] = uint8(copy(s.pongs[i][:], p))
}

// writeFrame masks and writes one frame. It returns false if the writer
// must stop.
func (s *session) writeFrame(buf *[]byte, op frame.Opcode, rsv1, fin bool, payload []byte) bool {
	h := frame.Header{Fin: fin, RSV1: rsv1, Opcode: op, Masked: true, Length: uint64(len(payload))}
	_, _ = rand.Read(h.Key[:]) // never fails
	b := frame.AppendHeader((*buf)[:0], h)
	start := len(b)
	b = append(b, payload...)
	frame.Mask(h.Key, 0, b[start:])
	*buf = b
	if _, err := s.conn.Write(b); err != nil {
		s.writeFail(err)
		return false
	}
	return true
}

// ---------------------------------------------------------------- reader

func (s *session) reader() {
	defer s.exit()
	pool := &s.ws.pool
	var (
		msg        []byte
		inMessage  bool
		msgOp      frame.Opcode
		compressed bool
		valid      utf8s.Validator
		ctl        [frame.MaxControlPayload]byte
	)
	defer func() {
		if msg != nil {
			pool.put(msg)
		}
	}()

	for {
		h, err := s.readHeader()
		if err != nil {
			if errors.Is(err, errDecode) {
				s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: %w", ErrProtocol, err))
			} else {
				s.ioFail(err)
			}
			return
		}
		if err := h.CheckFromServer(s.deflate); err != nil {
			s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: %w", ErrProtocol, err))
			return
		}

		if h.Opcode.IsControl() {
			p := ctl[:h.Length]
			if _, err := io.ReadFull(s.br, p); err != nil {
				s.ioFail(unexpectedEOF(err))
				return
			}
			switch h.Opcode {
			case frame.Ping:
				s.mu.Lock()
				if !s.closeQueued {
					s.queuePong(p)
					signal(s.kick)
				}
				s.mu.Unlock()
				if !s.deliver(evPing, append(pool.get(), p...)) {
					return
				}
			case frame.Pong:
				if !s.deliver(evPong, append(pool.get(), p...)) {
					return
				}
			case frame.Close:
				s.onClose(p)
				return
			}
			continue
		}

		// Data frames: RFC 6455 §5.4.
		switch {
		case h.Opcode == frame.Continuation && !inMessage:
			s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: continuation frame without a message", ErrProtocol))
			return
		case h.Opcode != frame.Continuation && inMessage:
			s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: new data frame in the middle of a fragmented message", ErrProtocol))
			return
		case h.Opcode != frame.Continuation:
			inMessage, msgOp, compressed = true, h.Opcode, h.RSV1
			msg = pool.get()
			valid.Reset()
		}
		if h.Length > uint64(math.MaxInt-len(msg)) {
			s.fail(uint16(CloseMessageTooBig), fmt.Errorf("%w: message too large for this platform", ErrProtocol))
			return
		}
		var v *utf8s.Validator
		if msgOp == frame.Text && !compressed {
			v = &valid // fail fast (§8.1)
		}
		if msg, err = s.readPayload(msg, int(h.Length), v); err != nil {
			if err == errInvalidUTF8 {
				s.fail(uint16(CloseInvalidPayload), ErrInvalidUTF8)
			} else {
				s.ioFail(err)
			}
			return
		}
		if !h.Fin {
			continue
		}

		inMessage = false
		if compressed {
			out, err := s.decomp.Decompress(pool.get(), msg)
			pool.put(msg)
			msg = nil
			if err != nil {
				pool.put(out)
				s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: %w", ErrProtocol, err))
				return
			}
			msg = out
		}
		if msgOp == frame.Text && ((compressed && !utf8.Valid(msg)) || (!compressed && !valid.Complete())) {
			s.fail(uint16(CloseInvalidPayload), ErrInvalidUTF8)
			return
		}
		kind := evBinary
		if msgOp == frame.Text {
			kind = evText
		}
		ev := msg
		msg = nil
		if !s.deliver(kind, ev) {
			return
		}
	}
}

// deliver queues an event for the callbacks. It returns false if the
// session was shut down while the reader waited for space.
func (s *session) deliver(kind inKind, data []byte) bool {
	return s.ws.in.push(inEvent{kind: kind, data: data}, s.closingCh, s.abortCh)
}

// onClose handles the server's Close frame.
func (s *session) onClose(p []byte) {
	code, reason, err := frame.ParseClose(p)
	switch {
	case errors.Is(err, frame.ErrCloseReason):
		s.fail(uint16(CloseInvalidPayload), ErrInvalidUTF8)
		return
	case errors.Is(err, frame.ErrCloseCode):
		s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: %w %d, reason %q", ErrProtocol, err, code, reason))
		return
	case err != nil:
		s.fail(uint16(CloseProtocolError), fmt.Errorf("%w: %w", ErrProtocol, err))
		return
	}
	s.mu.Lock()
	s.closeReceived = true
	s.setReason(&CloseError{Code: CloseCode(code), Reason: string(reason)})
	s.beginClosing()
	if s.closeSent {
		s.mu.Unlock()
		s.shutdown() // the exchange is complete (D11)
		return
	}
	if !s.closeQueued {
		// Answer at once (D20), echoing the code.
		s.sendClose, s.immediate = true, true
		s.closeCode, s.closeReason = 0, ""
		if code != frame.NoStatus {
			s.closeCode = code
		}
	}
	signal(s.kick)
	s.mu.Unlock()
}

// readStep bounds how much memory a frame header alone can make the
// reader allocate: the buffer grows only as the payload arrives.
const readStep = 64 << 10

var errInvalidUTF8 = errors.New("invalid UTF-8")

// readPayload appends n payload bytes to msg. If v is not nil it validates
// every chunk as it arrives.
func (s *session) readPayload(msg []byte, n int, v *utf8s.Validator) ([]byte, error) {
	for n > 0 {
		k := min(n, max(readStep, cap(msg)-len(msg)))
		msg = slices.Grow(msg, k)
		p := msg[len(msg) : len(msg)+k]
		if _, err := io.ReadFull(s.br, p); err != nil {
			return msg, unexpectedEOF(err)
		}
		msg = msg[:len(msg)+k]
		if v != nil && !v.Write(p) {
			return msg, errInvalidUTF8
		}
		n -= k
	}
	return msg, nil
}

// errDecode marks a header that cannot be decoded.
var errDecode = errors.New("invalid frame header")

// readHeader reads and decodes the next frame header.
func (s *session) readHeader() (frame.Header, error) {
	b, err := s.br.Peek(2)
	if err != nil {
		if len(b) > 0 {
			err = unexpectedEOF(err)
		}
		return frame.Header{}, err
	}
	need := 2
	switch b[1] & 0x7F {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	if b[1]&0x80 != 0 {
		need += 4
	}
	b, err = s.br.Peek(need)
	if err != nil {
		return frame.Header{}, unexpectedEOF(err)
	}
	h, n, err := frame.Decode(b)
	if err != nil {
		return frame.Header{}, fmt.Errorf("%w: %w", errDecode, err)
	}
	_, _ = s.br.Discard(n)
	return h, nil
}

// unexpectedEOF turns io.EOF in the middle of a frame into
// io.ErrUnexpectedEOF.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
