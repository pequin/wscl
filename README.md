# wscl

A WebSocket client for Go (RFC 6455, RFC 7692 `permessage-deflate`) built only on the standard library.

`wscl` is made for long-lived streaming connections, such as exchange market data, where you need three things: no message is lost or reordered, the client reconnects without losing what you queued to send, and you can always tell why a session ended.

```go
ws := wscl.New("wss://stream.binance.com:9443/ws/btcusdt@trade")
ws.Listen.Text(func(msg []byte) { fmt.Printf("%s\n", msg) })
if err := ws.Connect(); err != nil {
	log.Fatal(err)
}
log.Println("session ended:", ws.Wait())
```

## Contents

- [Status](#status)
- [Features](#features)
- [Installation](#installation)
- [The model](#the-model)
- [Receiving](#receiving)
- [Sending](#sending)
- [Ping and Pong](#ping-and-pong)
- [Closing](#closing)
- [Errors](#errors)
- [Reconnecting](#reconnecting)
- [Exchanges](#exchanges)
- [Options](#options)
- [Compression](#compression)
- [Concurrency](#concurrency)
- [Performance](#performance)
- [Verification](#verification)
- [Limitations](#limitations)
- [License](#license)

## Status

The `alpha` branch is a rewrite from scratch with a new API; the previous implementation remains on `main`, and the two are not compatible. The library is complete and verified (see [Verification](#verification)). The API is not expected to change, but it is not tagged yet: the long runs on live exchanges are still going.

Requires Go 1.25 or later. There are no dependencies outside the standard library.

## Features

- **One reusable client per endpoint.** `Connect` → session → `Wait` → `Connect` again; the client survives any number of sessions.
- **An outbound queue that survives reconnects.** `Send` never blocks and never waits for the network. Whatever was not sent goes out in the next session, in order. A message interrupted by a broken connection is sent again whole.
- **Inbound messages through callbacks**, called one at a time in the order the messages arrived.
- **An automatic Pong ahead of all queued data.** A large upload delays it by one frame at most.
- **Automatic fragmentation and reassembly** of messages of any size.
- **Compression on the server's terms.** `permessage-deflate` is always offered, and the server decides.
- **Plain Go errors.** Every call reports its own failure; `Wait` tells why a session ended.
- **Clean closing.** `Disconnect` sends what is already queued, exchanges Close frames and delivers every inbound message until the server's Close.
- **TLS, HTTP proxies with authentication, custom dialers (SOCKS5, unix sockets), redirects, cookies, subprotocols and custom headers.**
- **No allocation per inbound message** in the steady state, and one allocation per `Send` (the copy of the message).

## Installation

```sh
go get github.com/pequin/wscl@alpha
```

```go
import "github.com/pequin/wscl"
```

## The model

```text
              New(url, options…)
                      │
                      ▼
   ┌────────────► Connect() ──── error ──► retry later
   │                  │ ok
   │                  ▼
   │       session: Listen.* callbacks run,
   │       Send.* messages go out
   │                  │
   │       server Close / broken connection /
   │       Disconnect / Abort
   │                  │
   │                  ▼
   └──────────── Wait() returns why
```

- **One `*WebSocket` serves one URL**, and is created only with `New`. `New` opens no connection and starts no goroutines.
- **A session** lasts from a successful `Connect` to its end. While no session is open, `Send` still accepts messages and the queue keeps them for the next session.
- **The package never checks liveness.** It sends no Ping of its own and has no read deadline. A connection is alive until the socket breaks or the server sends Close. Detecting a silent server is your policy; see [Reconnecting](#reconnecting).
- **Programmer errors terminate the process** through `log.Fatal`: an invalid URL, an invalid option, a Ping longer than 125 bytes, an invalid close code, a copied `WebSocket`. Network and protocol problems are always returned as errors.

## Receiving

```go
ws.Listen.Text(func(msg []byte) { … })   // text messages, valid UTF-8
ws.Listen.Binary(func(msg []byte) { … }) // binary messages
ws.Listen.Ping(func(msg []byte) { … })   // server Pings (already answered)
ws.Listen.Pong(func(msg []byte) { … })   // server Pongs
```

Each callback receives a whole message: fragments are reassembled, compressed messages are decompressed, and text is checked to be valid UTF-8.

These rules hold for every callback:

- **Callbacks run one at a time, on one internal goroutine, never in parallel**, across sessions too. You need no locks for state that only callbacks touch.
- **They are called in wire order.** A Ping or Pong that arrives between the fragments of a message is delivered before that message, because it arrived first.
- **`msg` is valid only until the callback returns.** The buffer is reused. To keep the message, copy it: `bytes.Clone(msg)`.
- **A callback may call any method except `Wait`**, including `Send`, `Connect`, `Disconnect` and `Abort`. `Wait` waits for the callbacks to finish, so calling it from one would block forever.
- **Callbacks can be set, replaced or removed (`nil`) at any time.** Messages without a callback are dropped.
- **No message is lost while closing.** After `Disconnect` every message the server sends before its Close is delivered, and `Wait` returns only after the last callback of the session has returned.

### Keep callbacks fast

Reading the socket does not wait for callbacks: messages go into an inbound queue of 16 MiB, so a slow callback only delays delivery. A waiting message counts with 64 bytes besides its payload, so the limit holds for the memory of tiny messages too. But a callback must keep up with the stream **on average**. When the queue is full, the client stops reading the socket. It then cannot see server Pings, and a server that requires a Pong closes the connection: Binance does that after one minute.

Do heavy work elsewhere:

```go
work := make(chan []byte, 4096)
ws.Listen.Text(func(msg []byte) {
	work <- bytes.Clone(msg) // the callback only hands the message over
})
go func() {
	for msg := range work {
		process(msg) // slow parsing, database writes, …
	}
}()
```

## Sending

```go
if err := ws.Send.Text([]byte(`{"op":"subscribe"}`)); err != nil {
	log.Print(err) // ErrInvalidUTF8 or ErrSendQueueFull
}
ws.Send.Binary(payload)
ws.Send.Ping([]byte("hi")) // ≤ 125 bytes, ahead of queued data
ws.Send.Pong(nil)          // an unsolicited Pong, ≤ 125 bytes

messages, size := ws.Send.Pending() // still queued, including the message going out
log.Printf("%d messages, %d bytes queued", messages, size)
log.Printf("%d dropped", ws.Send.Clear()) // everything that has not started to go out
```

How the queue behaves:

- **`Send` copies the message and returns at once.** It never blocks and never waits for the network. A `nil` error means *queued*, not *delivered*: the package gives no delivery confirmation. If you need one, it has to come from the server, as an application-level acknowledgement.
- **The queue belongs to the `WebSocket`, not to a session.** `Send` works before the first `Connect`, during a session and between sessions. Queued messages go out as soon as a session is open.
- **The order is FIFO.** A message leaves the queue only after the kernel has accepted its last byte. If the connection breaks in the middle of a message, that message stays at the head of the queue and is sent again whole in the next session.
- **The bytes that reached the kernel are gone for good.** When a connection breaks, messages already handed to the kernel may or may not have reached the server, and nothing can tell which. Not even the client's own kernel knows.
- **Messages of any size are fragmented automatically** into frames of at most `MaxFrameSize` (32 KiB). Ping, Pong and Close frames may go between the fragments, but the fragments of two data messages never mix.
- **Ping and Pong overtake data.** They are sent in a priority lane, ahead of queued data messages.
- **The queue is limited**: `SendQueue`, 4 MiB of payload by default. When it is full, `Send` returns `ErrSendQueueFull` and the message is not accepted; everything queued before it is intact. The limit is soft: a message of any size enters an empty queue.

### Session-scoped messages

Some messages only make sense within one session: subscriptions, logins, application-level pings. If the connection breaks before such a message goes out, it stays in the queue and would be sent again in the next session, next to the new one you send there. Drop stale messages before connecting:

```go
ws.Send.Clear() // no session is open: this removes everything queued
if err := ws.Connect(); err != nil { … }
ws.Send.Text(subscribe) // the subscription of this session
```

If instead your queue holds messages that must survive a reconnect, such as orders, do not call `Clear`: they go out in the next session.

## Ping and Pong

- **Server Pings are answered automatically.** Every Ping gets its own Pong with the same payload, in order, ahead of all queued data; a large upload delays the Pong by one frame at most (`MaxFrameSize`). The `Listen.Ping` callback is only a notification: the Pong does not depend on it.
- **Up to 16 Pongs wait for the writer.** If more Pings arrive before the writer catches up, the newest waiting Pong is replaced by the one for the latest Ping. RFC 6455 §5.5.3 allows this, and it keeps the memory per session bounded.
- **The package never sends Ping on its own.** Use `Send.Ping` and `Listen.Pong` if you want a keepalive or round-trip times.

## Closing

| Call | What it does | Returns |
|---|---|---|
| `Disconnect()` | sends everything queued **before** the call, then Close 1000; delivers inbound messages until the server's Close; closes the socket | `nil` after a clean exchange; `ErrTimeout`, `ErrConnectionLost` or `ErrNotConnected` |
| `DisconnectWith(code, reason)` | the same with your code (1000–1003, 1007–1014, 3000–4999) and a reason of at most 123 bytes | as `Disconnect` |
| `Abort()` | closes the socket at once, without Close | `nil`, or `ErrNotConnected` |

- **The boundary.** `Disconnect` sends the messages that were queued before the call. Messages queued during closing stay in the queue for the next session.
- **The server's Close wins.** If the server sends Close while the queue is still being sent, sending stops and the answering Close goes out at once. The unsent messages stay queued.
- **Closing is bounded by `CloseTimeout`** (5 s). After it the socket is closed by force and `Disconnect` returns `ErrTimeout`.
- **Calling during `Connect`** aborts the handshake: `Connect` returns `ErrAborted`, and `Disconnect` or `Abort` returns `nil`.
- **Repeated and concurrent calls** wait for the same end and return the same result.
- **`Connect` while a session is ending** (closing, just aborted, or just broken) first waits for the end, then connects.

The queue is never dropped by closing. To discard it, call `Send.Clear()`.

## Errors

Every call returns its own errors. `Wait` returns why the session ended, and the result is never `nil`:

| `Wait` returns | Meaning |
|---|---|
| `ErrClosed` | you closed the session: `Disconnect`, `DisconnectWith` or `Abort` |
| `*CloseError` | the server sent Close; `Code` and `Reason` are inside (`CloseNoStatus` if it sent no code) |
| `ErrConnectionLost` | the connection broke without Close: EOF, RST, an I/O or TLS error, which is wrapped |
| `ErrProtocol` | the server violated the protocol; the client sent Close 1002. If it was a Close with a code that must not be sent, the code and the reason are in the text |
| `ErrInvalidUTF8` | the server sent invalid text; the client sent Close 1007 |
| `ErrNotConnected` | `Connect` has never succeeded, or a handshake is in progress |

The server's reason comes first. An exchange that turns a client away sends a message, a Close with the reason, and closes TCP; if the client is writing at that moment, its write fails before the reason has been read. The client then goes on reading for up to one second, so what the server said is delivered and `Wait` returns its `*CloseError` rather than a write error.

`Connect` returns:

| Error | Meaning |
|---|---|
| `*HandshakeError` | the server did not answer `101 Switching Protocols`, or its answer was invalid. `StatusCode`, `Header` and the first 1 KiB of `Body` are inside, for diagnosing 401, 403 and 429. The body is waited for at most one second, and a status that has arrived is never replaced by `ErrTimeout` |
| DNS, TCP, TLS or proxy errors | the cause is wrapped: `*net.OpError`, `*net.DNSError`, x509 errors… |
| `ErrTimeout` | `HandshakeTimeout` expired; `errors.Is(err, os.ErrDeadlineExceeded)` is also true |
| `ErrAborted` | `Disconnect` or `Abort` was called from another goroutine |
| `ErrAlreadyConnected` | a session is open, or another `Connect` is in progress |

Errors are compared with `errors.Is` and `errors.As`:

```go
err := ws.Wait()
var ce *wscl.CloseError
switch {
case errors.Is(err, wscl.ErrClosed):
	// we closed it
case errors.As(err, &ce):
	log.Printf("server closed: %v %q", ce.Code, ce.Reason)
default:
	log.Printf("lost: %v", err) // ErrConnectionLost, ErrProtocol, ErrInvalidUTF8
}

if err := ws.Connect(); err != nil {
	var he *wscl.HandshakeError
	if errors.As(err, &he) && he.StatusCode == http.StatusTooManyRequests {
		// back off longer
	}
}
```

## Reconnecting

The package does not reconnect on its own: when to retry, how long to wait, and whether a silent server is dead are application decisions. A complete loop is short. It reconnects with exponential backoff, subscribes in every session, aborts a session that has been silent for too long, and stops cleanly when the context is cancelled:

```go
package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"time"

	"github.com/pequin/wscl"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	ws := wscl.New("wss://ws-feed.exchange.coinbase.com")

	var last atomic.Int64 // time of the last inbound message
	ws.Listen.Text(func(msg []byte) {
		last.Store(time.Now().UnixNano())
		handle(bytes.Clone(msg))
	})

	// The watchdog: a session silent for 30 s is dead.
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if ws.IsConnected() && time.Since(time.Unix(0, last.Load())) > 30*time.Second {
					ws.Abort()
				}
			}
		}
	}()

	// Disconnect cleanly on Ctrl-C; this also interrupts a Connect.
	go func() {
		<-ctx.Done()
		ws.Disconnect()
	}()

	backoff := time.Second
	for ctx.Err() == nil {
		ws.Send.Clear() // drop the subscription of a session that is gone
		last.Store(time.Now().UnixNano())
		if err := ws.Connect(); err != nil {
			log.Printf("connect: %v (retry in %v)", err, backoff)
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, time.Minute)
			continue
		}
		backoff = time.Second
		if ctx.Err() != nil { // cancelled while connecting
			ws.Disconnect()
			break
		}
		ws.Send.Text([]byte(`{"type":"subscribe","product_ids":["BTC-USD"],"channels":["matches"]}`))

		err := ws.Wait()
		if errors.Is(err, wscl.ErrClosed) {
			continue // our own Disconnect or Abort: the loop condition decides
		}
		log.Printf("session ended: %v", err)
	}
}

func handle(msg []byte) { log.Printf("%s", msg) }
```

The loop needs no extra synchronisation, because the client is built for it:

- **`Wait` returns only after the session's last callback**, so per-session state can be reset after it without races.
- **`Disconnect` and `Abort` may be called from any goroutine at any time**, including during `Connect`.

## Exchanges

`go run ./internal/cmd/exchanges` opens two sessions with each of 34 public endpoints and prints how they behave. No exchange needs an option of this package. What differs belongs to the application, and this is what to know (observed in December 2026):

| What | Where | What to do |
|---|---|---|
| Data in Binary messages | HTX, BingX, CoinEx (gzip), MEXC Spot (Protocol Buffers), Upbit, Bithumb (JSON) | set `Listen.Binary` and unpack; this is not `permessage-deflate` |
| The exchange sends a heartbeat **inside messages** and waits for an answer | HTX, BingX, Crypto.com | answer with `Send.Text` from the callback |
| The exchange expects a heartbeat **from you**, usually every 20–30 s | OKX, Bitget, Bybit, KuCoin, MEXC and others | send its own ping message on a timer; for most a protocol `Send.Ping` is not a substitute |
| Protocol Pings | Binance, Kraken Futures, Crypto.com, Bitstamp, dYdX, bitFlyer, Backpack, Aster | nothing: the Pong is automatic |
| Our `Send.Ping` is not answered | WhiteBIT | do not judge by it whether the connection is alive |
| Long requests are refused | Bitstamp: more than 512 bytes, Close 1009 | split subscriptions |
| No Close in answer to ours, TCP just ends | Hyperliquid, CoinEx, WhiteBIT, Backpack, sometimes Kraken Futures | `Disconnect` returns `ErrConnectionLost`; nothing is wrong |
| Large first messages | Coinbase Advanced Trade: over 4 MB | nothing: the size is not limited |
| IPv6 goes another way than IPv4 | all behind Cloudflare and CloudFront | if connections are reset on one machine only, try IPv4: `NetDialer` with a dialer that always uses `"tcp4"` |
| The URL is given out by a REST request | KuCoin | ask for it and create a new client for every session |

Compression (`permessage-deflate`) was accepted by Binance, Coinbase, OKX, Bybit, KuCoin, Bitstamp, Deribit, dYdX, Upbit, Bithumb, Backpack and Aster, with every combination of context takeover. A long subscription, which the client compresses, was understood by all of them.

## Options

Options are passed to `New` and cannot be changed later.

| Option | Default | Purpose |
|---|---|---|
| `Header(name, value)` / `.Set(name, value)` | `User-Agent: wscl` | handshake headers: `Authorization`, `Origin`, API keys |
| `Subprotocols(p…)` | none | `Sec-WebSocket-Protocol`, in order of preference; the choice is in `Info().Subprotocol` |
| `TLSConfig(cfg)` | system roots, TLS 1.2+ | TLS for `wss://` and for an `https://` proxy; the config is cloned |
| `Proxy(fn)` | no proxy | HTTP CONNECT proxy; `http.ProxyFromEnvironment` fits. `user:pass@` in the proxy URL becomes `Proxy-Authorization: Basic` |
| `NetDialer(fn)` | `net.Dialer`, Happy Eyeballs, 15 s keepalive | your own dialer: SOCKS5, unix sockets, custom keepalive |
| `CookieJar(jar)` | none | sends cookies and stores `Set-Cookie` from handshake responses |
| `Redirects(max)` | 0 | follow up to `max` HTTP redirects during the handshake |
| `SendQueue(bytes)` | 4 MiB | the size of the outbound queue (sum of payloads); a soft limit |
| `MaxFrameSize(bytes)` | 32 KiB | the largest outbound frame; bounds the delay of the automatic Pong |
| `HandshakeTimeout(d)` | 10 s | DNS + TCP + proxy + TLS + HTTP upgrade |
| `CloseTimeout(d)` | 5 s | sending the queue, the Close exchange and closing the socket |

```go
ws := wscl.New("wss://api.example.com/ws",
	wscl.Header("Authorization", "Bearer "+token).Set("Origin", "https://example.com"),
	wscl.Subprotocols("v2.json", "v1.json"),
	wscl.Proxy(http.ProxyFromEnvironment),
	wscl.SendQueue(16<<20),
	wscl.HandshakeTimeout(5*time.Second),
)
```

Notes on the options:

- **Headers.** Names are case-insensitive. Several header sets are merged in order, and a later value wins. The headers that belong to the protocol (`Host`, `Upgrade`, `Connection`, `Sec-WebSocket-*`) cannot be set.
- **Redirects.** `http://` and `https://` locations mean `ws://` and `wss://`. A move from `wss://` to `ws://` is always refused. On a move to another host, `Authorization`, `Cookie` and `Proxy-Authorization` are not sent; cookies for the new host come from the jar again.
- **MaxFrameSize** only affects outbound frames. Inbound frames of any size are accepted. RFC 6455 gives the server no way to announce a frame size, so lower it only if the server or a proxy limits frames.

After a successful `Connect`, `ws.Info()` describes the session:

```go
info := ws.Info()
log.Println(info.Subprotocol)    // chosen by the server
log.Println(info.Compression)    // see Compression
log.Println(info.ResponseHeader) // headers of the 101 response
log.Println(info.LocalAddr, info.RemoteAddr)
```

## Compression

There is no compression option, because the server decides. The client always offers `permessage-deflate` with context takeover in both directions, the offer that compresses best. The server then accepts the extension or not, and may demand that either side reset its compression context after every message. `Info().Compression` shows what was agreed:

```go
c := ws.Info().Compression
log.Println(c.Enabled)               // the server accepted permessage-deflate
log.Println(c.ClientContextTakeover) // the client keeps its window across messages
log.Println(c.ServerContextTakeover) // the server keeps its window across messages
```

What the client does with compression:

- **Outbound messages of 512 bytes and more are compressed** with `flate.BestSpeed`; smaller ones are sent as they are. Compressing takes about 0.8 MiB per connection; it is released when there has been nothing to compress for 10 seconds, and the next long message starts with an empty window.
- **Inbound messages are decompressed** whenever the server compressed them.

The client never offers `client_max_window_bits`, because Go's `compress/flate` always compresses with a 32 KiB window and cannot honour a smaller one. A server that insists on that parameter gets a connection without compression.

## Concurrency

- **Every method is safe for concurrent use** from any number of goroutines.
- **`Send.*` never blocks.**
- **Callbacks never run in parallel** with each other.
- **`Connect`, `Disconnect`, `Abort` and `Send.*` may be called from callbacks**; only `Wait` may not.
- **A session runs three goroutines**: the reader, the writer and the callback dispatcher. All of them exit when the session ends and its last callback has returned. Between sessions the client holds no goroutines and no sockets.
- **A `WebSocket` must not be copied.** A copy is detected and terminates the process.

## Performance

Measured on an Intel Core i5-4278U (2014, 2 cores, 4 threads) over loopback; Go's benchmark harness; medians of six runs. They are in `testdata/bench/baseline.txt`.

| Benchmark | Time | Throughput | Allocations |
|---|---|---|---|
| `Send.Text`, 64 B (queueing only) | 286 ns | | 1 (the copy) |
| inbound message, 64 B, to the callback | 1.0 µs | ≈ 950 000 msg/s | 0 |
| inbound message, 1 KiB | 1.4 µs | 740 MB/s | 0 |
| inbound message, 64 KiB | 22 µs | 1.2 GB/s | 0 |
| outbound message, 64 KiB, to the socket | 46 µs | 1.5 GB/s | |
| outbound message, 64 B | 6.7 µs | | |

A small outbound message costs one `write` system call, because each frame is written with one call and never coalesced with the next one. For market-data clients, which mostly receive, this does not matter.

## Verification

Everything below is in the repository and runs with Go alone; only Autobahn needs Docker or Podman.

| What | How | Result |
|---|---|---|
| Unit and scenario tests | `go test -race ./...` | ≈ 99% coverage of the package; run with `-cpu 1,2,8 -shuffle=on` |
| Every inbound frame case, every closing path | `session_test.go` | including fragments interleaved with control frames, invalid UTF-8 split across fragments, inbound messages from 0 bytes to 256 MiB |
| A fault-injecting TCP proxy | `internal/chaos`, `chaos_test.go` | latency, bandwidth limits, 1-byte fragmentation, half-open connections, FIN and RST mid-stream, a black hole |
| A model test of the outbound queue | `model_test.go` | 2000 random scenarios with cuts and aborts: no duplicates, no reordering, no loss without a cut |
| Leaks | `stress_test.go` | 10 000 connect–disconnect and connect–RST cycles: goroutines, file descriptors and heap do not grow |
| Pong priority | `stress_test.go` | at most one data frame between a Ping and its Pong while 50 MiB is being sent |
| [Autobahn Testsuite](https://github.com/crossbario/autobahn-testsuite) | `go run ./internal/cmd/autobahn` | 517 cases, no FAILED; 13.3–13.6 are unimplemented because they need `client_max_window_bits` |
| 25 h soak with eight kinds of faults | `go run ./internal/cmd/soak` | memory, goroutines and reconnects over a day |
| Live exchanges | `go run ./internal/cmd/canary` | Binance, Coinbase and Kraken with continuity checks (trade ids, depth sequences, Kraken book CRC32) |
| Many exchanges | `go run ./internal/cmd/exchanges` | 34 endpoints: handshake, compression both ways, heartbeats, closing; the message numbers of 14 of them are followed without a hole |
| An independent reference client | a Python oracle (`websockets`) on the same streams | every message is matched by exchange key: no loss, duplicate, corruption or reordering |

Benchmarks and comparing them with the baseline:

```sh
go test -run '^$' -bench . -count 6 ./... > new.txt
benchstat testdata/bench/baseline.txt new.txt
```

## Limitations

- **Client only.** There is no server side.
- **HTTP/1.1 upgrade only.** WebSockets over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) are not supported.
- **No `client_max_window_bits`**; see [Compression](#compression).
- **No liveness check and no automatic reconnect.** These are application policy; see [Reconnecting](#reconnecting).
- **No limit on inbound message size.** A message is held in memory whole, so a hostile server can make the client allocate as much as it sends.
- **No delivery confirmation.** A queued message is gone once the kernel has accepted it.

## License

Apache License 2.0; see [LICENSE](LICENSE).
