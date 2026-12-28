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
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/pequin/wscl/internal/frame"
	"github.com/pequin/wscl/internal/handshake"
)

// WebSocket is a reusable client of one endpoint. Create it only with New;
// it must not be copied (log.Fatal).
type WebSocket struct {
	Listen Listener // callbacks for inbound messages
	Send   Sender   // the outbound queue

	self *WebSocket // detects copies
	url  *url.URL
	cfg  config
	out  *outQueue
	in   *inQueue
	cb   callbacks
	pool bufPool

	mu         sync.Mutex
	sess       *session                // current or last session
	connecting context.CancelCauseFunc // non-nil while Connect performs the handshake
	connected  atomic.Bool             // handshake done and closing not started
}

// Info describes an established session.
type Info struct {
	Subprotocol    string      // Sec-WebSocket-Protocol chosen by the server
	Compression    Compression // permessage-deflate as the server accepted it
	ResponseHeader http.Header // headers of the 101 response
	LocalAddr      net.Addr
	RemoteAddr     net.Addr
}

// Compression describes permessage-deflate (RFC 7692) in a session.
//
// The client always offers the extension with context takeover in both
// directions, which compresses best; the server decides whether to accept
// it and may demand that either side reset its context after every
// message. There is no option: the choice is the server's. Outbound
// messages of 512 bytes and more are compressed with flate.BestSpeed, and
// the memory for that is released when none has been sent for 10 seconds;
// inbound messages are decompressed whenever the server compressed them.
type Compression struct {
	Enabled               bool // the server accepted permessage-deflate
	ClientContextTakeover bool // the client keeps its LZ77 window across messages
	ServerContextTakeover bool // the server keeps its LZ77 window across messages
}

// New creates a client for url. It opens no connections and starts no
// goroutines.
//
// url must have the scheme ws:// or wss://, a non-empty host and a valid
// port; userinfo, a fragment and whitespace are not allowed. An invalid
// url or invalid options are programmer errors: log.Fatal.
func New(url string, opts ...Option) *WebSocket {
	u, err := handshake.ParseURL(url)
	if err != nil {
		fatal("New: %v", err)
		return nil
	}
	cfg := defaultConfig()
	for i, o := range opts {
		if o == nil {
			fatal("New: option %d is nil", i)
			return nil
		}
		o.apply(&cfg)
	}
	ws := &WebSocket{url: u, cfg: cfg}
	ws.self = ws
	ws.Listen = Listener{ws: ws}
	ws.Send = Sender{ws: ws}
	ws.out = newOutQueue(cfg.sendQueue)
	ws.in = newInQueue(cfg.readQueue, &ws.cb, &ws.pool)
	return ws
}

// check terminates the process for a nil, copied or zero-value WebSocket.
func (ws *WebSocket) check() {
	switch {
	case ws == nil:
		fatal("method called on a nil *WebSocket")
	case ws.self != ws:
		fatal("WebSocket was copied or not created by New")
	}
}

// Connect opens a connection and blocks until the handshake is complete
// (at most HandshakeTimeout). After success the queued outbound messages
// start to go out at once.
//
// If the previous session is ending (Disconnect, Abort, a server Close, a
// broken connection), Connect first waits for the end (at most
// CloseTimeout; this wait is not part of HandshakeTimeout) and then
// connects.
//
// Errors: *HandshakeError; DNS/TCP/TLS/proxy errors (wrapping
// *net.OpError, x509 errors and so on); ErrTimeout; ErrAborted (Disconnect
// or Abort was called from another goroutine); ErrAlreadyConnected (a
// session is open or another Connect is performing the handshake).
//
// Connect may be called from callbacks.
func (ws *WebSocket) Connect() error {
	ws.check()
	ws.mu.Lock()
	for {
		if ws.connecting != nil {
			ws.mu.Unlock()
			return ErrAlreadyConnected
		}
		s := ws.sess
		if s == nil || s.isDead() {
			break
		}
		if !s.isClosing() {
			ws.mu.Unlock()
			return ErrAlreadyConnected
		}
		// D18: wait for the previous session to close; closing is bounded
		// by CloseTimeout.
		ws.mu.Unlock()
		<-s.dead
		ws.mu.Lock()
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	ctx, stop := context.WithTimeoutCause(ctx, ws.cfg.handshakeTimeout, ErrTimeout)
	defer stop()
	ws.connecting = cancel
	ws.mu.Unlock()

	res, err := handshake.Do(ctx, ws.url, &handshake.Config{
		Header:       ws.cfg.header,
		Subprotocols: ws.cfg.subprotocols,
		TLS:          ws.cfg.tls,
		Proxy:        ws.cfg.proxy,
		Dial:         ws.cfg.dial,
		Jar:          ws.cfg.jar,
		MaxRedirects: ws.cfg.redirects,
	})

	ws.mu.Lock()
	defer ws.mu.Unlock()
	ws.connecting = nil
	if err == nil && ctx.Err() != nil {
		// Aborted or timed out right after the handshake succeeded.
		res.Conn.Close()
		err = context.Cause(ctx)
	}
	if err != nil {
		var re *handshake.ResponseError
		if errors.As(err, &re) {
			return &HandshakeError{StatusCode: re.StatusCode, Header: re.Header, Body: re.Body, Err: re.Err}
		}
		return err
	}
	s := newSession(ws, res)
	ws.sess = s
	ws.connected.Store(true)
	ws.in.begin()
	s.start()
	return nil
}

// Disconnect closes the connection with code 1000:
//  1. the boundary is taken: the tail of the outbound queue at the call;
//  2. Send keeps accepting messages, but they go out in the next session;
//  3. the messages before the boundary are sent;
//  4. Close is sent; nothing is sent after it, not even a Pong; inbound
//     messages are delivered to the callbacks until the server's Close;
//  5. the socket is closed.
//
// If the server sends Close while the queue is being sent, sending stops
// and the answering Close goes out at once. What was not sent stays in the
// queue; Disconnect returns nil, Wait returns ErrClosed.
//
// Disconnect blocks until the socket is actually closed (at most
// CloseTimeout; then the socket is closed by force). What was not sent
// stays in the queue. While closing, the inbound queue limit is lifted so
// that no inbound message is lost.
//
// It returns nil if the Close exchange was clean. Errors: ErrTimeout;
// ErrConnectionLost; ErrNotConnected (neither a session nor a Connect in
// progress).
//
// Repeated and concurrent calls wait for the same end and return the same
// result. A call during Connect aborts the handshake and returns nil
// (Connect returns ErrAborted). Disconnect may be called from callbacks.
func (ws *WebSocket) Disconnect() error {
	return ws.DisconnectWith(CloseNormal, "")
}

// DisconnectWith is Disconnect with a custom code and reason.
// log.Fatal: a code that must not be sent (allowed are 1000–1003,
// 1007–1014, 3000–4999) or a reason longer than 123 bytes or not UTF-8.
func (ws *WebSocket) DisconnectWith(code CloseCode, reason string) error {
	ws.check()
	switch {
	case !frame.ValidCloseCode(uint16(code)):
		fatal("DisconnectWith: code %v must not be sent", code)
	case len(reason) > frame.MaxCloseReason:
		fatal("DisconnectWith: reason of %d bytes exceeds %d", len(reason), frame.MaxCloseReason)
	case !utf8.ValidString(reason):
		fatal("DisconnectWith: reason is not valid UTF-8")
	}
	ws.mu.Lock()
	if ws.connecting != nil {
		ws.connecting(ErrAborted)
		ws.mu.Unlock()
		return nil
	}
	s := ws.sess
	if s == nil || s.isDead() {
		ws.mu.Unlock()
		return ErrNotConnected
	}
	s.closeLocal(uint16(code), reason)
	ws.mu.Unlock()
	<-s.dead
	return s.disconnectResult()
}

// Abort closes the socket at once, without the closing handshake. The
// outbound queue is kept. It returns ErrNotConnected if there is neither a
// session nor a Connect in progress. A call during Connect aborts the
// handshake and returns nil (Connect returns ErrAborted). Abort may be
// called from callbacks.
func (ws *WebSocket) Abort() error {
	ws.check()
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.connecting != nil {
		ws.connecting(ErrAborted)
		return nil
	}
	s := ws.sess
	if s == nil || s.isDead() {
		return ErrNotConnected
	}
	s.abort()
	return nil
}

// Wait blocks until the current session ends and returns why. It returns
// when the socket is closed and every callback of the session has
// returned: after Wait there are no callbacks of the old session. If the
// session has already ended, Wait returns the reason at once. During a
// handshake (Connect has not returned) it returns ErrNotConnected at once.
//
// The result is never nil:
//
//	ErrClosed          — you closed the session (Disconnect, DisconnectWith, Abort);
//	*CloseError        — the server sent Close;
//	ErrConnectionLost  — the connection broke without Close (wraps io.ErrUnexpectedEOF, *net.OpError…);
//	ErrProtocol        — the server violated the protocol; Close 1002 was sent;
//	ErrInvalidUTF8     — the server sent invalid text; Close 1007 was sent;
//	ErrNotConnected    — Connect has never succeeded or a handshake is in progress.
//
// Wait must NOT be called from a callback: it waits for the callbacks,
// including the one it is called from, and would block forever. Use
// Disconnect inside callbacks.
func (ws *WebSocket) Wait() error {
	ws.check()
	ws.mu.Lock()
	s := ws.sess
	connecting := ws.connecting != nil
	ws.mu.Unlock()
	if connecting || s == nil {
		return ErrNotConnected
	}
	<-s.drained
	return s.waitResult()
}

// IsConnected reports whether a session is open: the handshake is done and
// closing has not started.
func (ws *WebSocket) IsConnected() bool {
	ws.check()
	return ws.connected.Load()
}

// Info returns the parameters of the current session, or the zero value
// without one.
func (ws *WebSocket) Info() Info {
	ws.check()
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if s := ws.sess; s != nil && !s.isDead() {
		return s.info
	}
	return Info{}
}
