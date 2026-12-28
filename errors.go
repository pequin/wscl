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
	"errors"
	"net/http"
	"os"
	"strconv"
)

var (
	// ErrNotConnected: there is no session. Wait also returns it while a
	// handshake is in progress and before the first successful Connect.
	ErrNotConnected = errors.New("wscl: not connected")

	// ErrAlreadyConnected: Connect was called while a session is open or
	// another Connect is performing the handshake.
	ErrAlreadyConnected = errors.New("wscl: already connected")

	// ErrAborted: Connect was interrupted by Disconnect or Abort called from
	// another goroutine.
	ErrAborted = errors.New("wscl: connect aborted")

	// ErrClosed: Wait reports that the session was closed by the client
	// (Disconnect, DisconnectWith or Abort).
	ErrClosed = errors.New("wscl: closed by client")

	// ErrConnectionLost: the connection broke without a Close frame (EOF,
	// RST, I/O or TLS error). The underlying cause is wrapped.
	ErrConnectionLost = errors.New("wscl: connection lost")

	// ErrProtocol: the server violated the protocol; the client closed the
	// connection with code 1002.
	ErrProtocol = errors.New("wscl: protocol violation by server")

	// ErrInvalidUTF8: Send.Text got invalid UTF-8, or (from Wait) the server
	// sent invalid UTF-8 text and the client closed with code 1007.
	ErrInvalidUTF8 = errors.New("wscl: invalid utf-8")

	// ErrTimeout: HandshakeTimeout or CloseTimeout expired.
	// errors.Is(ErrTimeout, os.ErrDeadlineExceeded) reports true.
	ErrTimeout error = &timeoutError{}

	// ErrSendQueueFull: the message was not accepted because the outbound
	// queue is full. Everything already queued is intact.
	ErrSendQueueFull = errors.New("wscl: send queue full")
)

// timeoutError is the type of ErrTimeout. It matches os.ErrDeadlineExceeded
// in errors.Is and implements net.Error.
type timeoutError struct{}

func (*timeoutError) Error() string { return "wscl: timeout" }

// Timeout reports true, like the deadline errors of package net.
func (*timeoutError) Timeout() bool { return true }

// Temporary reports true. It exists only to satisfy net.Error.
func (*timeoutError) Temporary() bool { return true }

// Is makes errors.Is(ErrTimeout, os.ErrDeadlineExceeded) report true.
func (*timeoutError) Is(target error) bool { return target == os.ErrDeadlineExceeded }

// HandshakeError reports that the server did not answer 101 Switching
// Protocols or that its handshake response was invalid. Connect returns it.
type HandshakeError struct {
	StatusCode int         // 0 if no response was received or parsed
	Header     http.Header // response header, if any
	Body       []byte      // first ≤ 1 KiB of the body (diagnostics for 401/403/429)
	Err        error       // details: wrong Sec-WebSocket-Accept, foreign subprotocol, …
}

func (e *HandshakeError) Error() string {
	msg := "wscl: handshake failed"
	if e.StatusCode != 0 {
		msg += ": HTTP " + strconv.Itoa(e.StatusCode)
		if text := http.StatusText(e.StatusCode); text != "" {
			msg += " " + text
		}
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the detail error.
func (e *HandshakeError) Unwrap() error { return e.Err }

// CloseError reports that the server sent a Close frame. Wait returns it.
type CloseError struct {
	Code   CloseCode // CloseNoStatus if the server sent no code
	Reason string
}

func (e *CloseError) Error() string {
	msg := "wscl: closed by server: " + e.Code.String()
	if e.Reason != "" {
		msg += " " + strconv.Quote(e.Reason)
	}
	return msg
}

// CloseCode is a WebSocket close status code (RFC 6455 §7.4).
type CloseCode uint16

// Close codes defined by RFC 6455 §7.4.1 and the IANA registry.
const (
	CloseNormal             CloseCode = 1000
	CloseGoingAway          CloseCode = 1001
	CloseProtocolError      CloseCode = 1002
	CloseUnsupportedData    CloseCode = 1003
	CloseNoStatus           CloseCode = 1005 // receive only: Close without a code
	CloseAbnormal           CloseCode = 1006 // local only: connection broke without Close
	CloseInvalidPayload     CloseCode = 1007
	ClosePolicyViolation    CloseCode = 1008
	CloseMessageTooBig      CloseCode = 1009
	CloseMandatoryExtension CloseCode = 1010
	CloseInternalError      CloseCode = 1011
	CloseServiceRestart     CloseCode = 1012
	CloseTryAgainLater      CloseCode = 1013
	CloseBadGateway         CloseCode = 1014
	CloseTLSHandshake       CloseCode = 1015 // local only
)

var closeCodeNames = map[CloseCode]string{
	CloseNormal:             "normal closure",
	CloseGoingAway:          "going away",
	CloseProtocolError:      "protocol error",
	CloseUnsupportedData:    "unsupported data",
	CloseNoStatus:           "no status",
	CloseAbnormal:           "abnormal closure",
	CloseInvalidPayload:     "invalid payload data",
	ClosePolicyViolation:    "policy violation",
	CloseMessageTooBig:      "message too big",
	CloseMandatoryExtension: "mandatory extension",
	CloseInternalError:      "internal error",
	CloseServiceRestart:     "service restart",
	CloseTryAgainLater:      "try again later",
	CloseBadGateway:         "bad gateway",
	CloseTLSHandshake:       "TLS handshake",
}

// String returns the code with its name, for example "1000 (normal closure)",
// or just the number for codes without a registered name, for example "4001".
func (c CloseCode) String() string {
	s := strconv.Itoa(int(c))
	if name, ok := closeCodeNames[c]; ok {
		s += " (" + name + ")"
	}
	return s
}
