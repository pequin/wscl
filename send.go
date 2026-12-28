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
	"unicode/utf8"

	"github.com/pequin/wscl/internal/frame"
)

// Sender is the outbound queue. It belongs to the WebSocket and outlives
// sessions: Send works before Connect, during a session and after it ends.
// Whatever was not sent goes out after the next Connect, in FIFO order.
//
// Every method copies msg and returns at once, without waiting for the
// network. A message of any size is split into frames of at most
// MaxFrameSize automatically; control frames (Pong, Ping, Close) may go
// between its fragments, but the fragments of two data messages never mix.
// A message leaves the queue only after the kernel has accepted its last
// byte. A message interrupted by a broken connection stays in the queue
// and is sent whole in the next session. The package gives no
// application-level delivery confirmation.
type Sender struct {
	ws *WebSocket
}

func (s Sender) get() *WebSocket {
	if s.ws == nil {
		fatal("Sender of a WebSocket not created by New")
		return nil
	}
	s.ws.check()
	return s.ws
}

// Text queues a text message of any size.
// Errors: ErrInvalidUTF8; ErrSendQueueFull.
func (s Sender) Text(msg []byte) error {
	ws := s.get()
	if !utf8.Valid(msg) {
		return ErrInvalidUTF8
	}
	return ws.out.push(frame.Text, msg)
}

// Binary queues a binary message of any size.
// Errors: ErrSendQueueFull.
func (s Sender) Binary(msg []byte) error {
	return s.get().out.push(frame.Binary, msg)
}

// Ping queues a Ping in the priority lane: it overtakes data messages.
// Errors: ErrSendQueueFull. log.Fatal: len(msg) > 125.
func (s Sender) Ping(msg []byte) error {
	ws := s.get()
	if len(msg) > frame.MaxControlPayload {
		fatal("Send.Ping: payload of %d bytes exceeds 125", len(msg))
	}
	return ws.out.push(frame.Ping, msg)
}

// Pong queues an unsolicited Pong (RFC 6455 §5.5.3) in the priority lane.
// Errors: ErrSendQueueFull. log.Fatal: len(msg) > 125.
func (s Sender) Pong(msg []byte) error {
	ws := s.get()
	if len(msg) > frame.MaxControlPayload {
		fatal("Send.Pong: payload of %d bytes exceeds 125", len(msg))
	}
	return ws.out.push(frame.Pong, msg)
}

// Pending returns the number of queued messages and their total payload,
// including the message being sent right now.
func (s Sender) Pending() (messages int, bytes int64) {
	return s.get().out.pending()
}

// Clear removes every queued message that has not started to go out and
// returns how many were removed. The message being sent right now is
// finished: a frame on the wire cannot be interrupted. During Disconnect it
// also removes the messages before the closing boundary.
func (s Sender) Clear() (messages int) {
	return s.get().out.clear()
}
