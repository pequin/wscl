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

// Package wscl is a WebSocket client (RFC 6455, RFC 7692 permessage-deflate)
// built only on the Go standard library.
//
// Model:
//
//   - One *WebSocket serves one endpoint (URL) and is reusable:
//     Connect → … → end of session → Connect → …
//   - Inbound messages are delivered to the Listen.* callbacks, which run
//     sequentially on one internal goroutine and never in parallel.
//   - Fragmentation is automatic: Send.* takes a whole message and splits it
//     into frames; a callback receives a whole message reassembled from its
//     fragments.
//   - Outbound messages are queued by Send.*. The queue belongs to the
//     WebSocket and outlives sessions: whatever was not sent goes out after
//     the next Connect.
//   - The package does not check liveness and never sends Ping on its own.
//     It answers every server Ping with a Pong automatically, ahead of the
//     queue.
//   - Errors are returned from calls. Wait returns why a session ended.
//   - Programmer errors (invalid URL, invalid arguments) terminate the
//     process through log.Fatal.
//
// All methods are safe for concurrent use by multiple goroutines.
package wscl
