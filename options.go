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
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// fatal reports a programmer error and terminates the process. Tests
// replace it.
var fatal = func(format string, args ...any) {
	log.Fatalf("wscl: "+format, args...)
}

// Defaults.
const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultCloseTimeout     = 5 * time.Second
	// readQueueSize is the inbound queue between reading the socket and
	// the callbacks (D27). The limit is soft: a message of any size enters
	// an empty queue. 16 MiB holds well over a minute of a busy exchange
	// stream; memory is used only while callbacks lag behind. A waiting
	// message counts with eventOverhead bytes besides its payload.
	readQueueSize       = 16 << 20
	defaultSendQueue    = 4 << 20
	defaultMaxFrameSize = 32 << 10
	minMaxFrameSize     = 125
	// compressIdle is how long the compressor is kept after the last message
	// that needed it. Many clients send one long message, a subscription, and
	// then only listen, for days and over hundreds of connections.
	compressIdle = 10 * time.Second
)

// config is the result of applying the options.
type config struct {
	header           http.Header
	subprotocols     []string
	tls              *tls.Config
	proxy            func(*http.Request) (*url.URL, error)
	dial             func(ctx context.Context, network, addr string) (net.Conn, error)
	jar              http.CookieJar
	redirects        int
	readQueue        int64
	sendQueue        int64
	maxFrameSize     int
	handshakeTimeout time.Duration
	closeTimeout     time.Duration
	compressIdle     time.Duration
}

func defaultConfig() config {
	return config{
		header:           http.Header{},
		readQueue:        readQueueSize,
		sendQueue:        defaultSendQueue,
		maxFrameSize:     defaultMaxFrameSize,
		handshakeTimeout: defaultHandshakeTimeout,
		closeTimeout:     defaultCloseTimeout,
		compressIdle:     compressIdle,
	}
}

// Option configures a WebSocket. It is applied only in New. Option has an
// unexported method, so it can be implemented only inside this package.
type Option interface {
	apply(*config)
}

type optionFunc func(*config)

func (f optionFunc) apply(c *config) { f(c) }

// Headers is a set of handshake request headers; it implements Option.
type Headers struct {
	h http.Header
}

// reservedHeaders are set by the package and cannot be overridden.
var reservedHeaders = []string{
	"Host", "Upgrade", "Connection", "Sec-Websocket-Key", "Sec-Websocket-Version",
	"Sec-Websocket-Extensions", "Sec-Websocket-Protocol",
}

// Header creates a set of handshake request headers (Origin,
// Authorization, User-Agent, X-Api-Key, …) with the first header
// name: value. Pass it to New like any option:
//
//	h := wscl.Header("X-Api-Key", "secret")
//	h.Set("Origin", "https://example.com")
//	ws := wscl.New(url, h)
//
// or chain: wscl.New(url, wscl.Header("A", "1").Set("B", "2")).
//
// Names are case-insensitive and canonicalized ("x-api-key" → "X-Api-Key").
// New takes a snapshot: changes after New do not affect the client. Several
// sets passed to New are merged in order; a later value for the same name
// wins. Without User-Agent the request carries "User-Agent: wscl".
//
// log.Fatal (at the call of Header or Set): the name is not an HTTP token,
// the value contains control characters, or the name is reserved (Host,
// Upgrade, Connection, Sec-WebSocket-Key, Sec-WebSocket-Version,
// Sec-WebSocket-Extensions, Sec-WebSocket-Protocol).
func Header(name, value string) *Headers {
	return (&Headers{h: http.Header{}}).Set(name, value)
}

// Set sets a header, replacing an earlier value with the same name
// (case-insensitive). It returns h for chaining.
func (h *Headers) Set(name, value string) *Headers {
	switch {
	case h == nil || h.h == nil:
		fatal("Headers.Set on a Headers not created by Header")
		return h
	case !isToken(name):
		fatal("Header: invalid header name %q", name)
		return h
	case !validHeaderValue(value):
		fatal("Header: invalid value for %q: control characters are not allowed", name)
		return h
	}
	canonical := http.CanonicalHeaderKey(name)
	if slices.Contains(reservedHeaders, canonical) {
		fatal("Header: %q is set by the package and cannot be overridden", name)
		return h
	}
	h.h.Set(canonical, value)
	return h
}

func (h *Headers) apply(c *config) {
	if h == nil || h.h == nil {
		fatal("New: nil *Headers")
		return
	}
	for k, v := range h.h {
		c.header[k] = slices.Clone(v)
	}
}

// Subprotocols sets Sec-WebSocket-Protocol in order of preference. The
// protocol chosen by the server is in Info().Subprotocol; if the server
// chooses one that was not offered, Connect returns *HandshakeError.
// log.Fatal: an empty value, a value that is not a token, duplicates.
func Subprotocols(protocols ...string) Option {
	for i, p := range protocols {
		if !isToken(p) {
			fatal("Subprotocols: invalid subprotocol %q", p)
		}
		if slices.Contains(protocols[:i], p) {
			fatal("Subprotocols: duplicate subprotocol %q", p)
		}
	}
	protocols = slices.Clone(protocols)
	return optionFunc(func(c *config) { c.subprotocols = protocols })
}

// TLSConfig sets the TLS template for wss:// and for an https proxy. The
// configuration is cloned; an empty ServerName is filled from the URL host
// (for a proxy, always the proxy host); ALPN is always "http/1.1". Default:
// system roots, TLS 1.2+.
func TLSConfig(cfg *tls.Config) Option {
	if cfg != nil {
		cfg = cfg.Clone()
	}
	return optionFunc(func(c *config) { c.tls = cfg })
}

// Proxy sets an HTTP proxy (CONNECT method). The function receives the
// handshake request (with an http or https URL) and returns the proxy URL,
// or nil for a direct connection; http.ProxyFromEnvironment fits. User and
// password from the proxy URL (http://user:pass@host:port) are sent in
// Proxy-Authorization: Basic. Default: no proxy.
func Proxy(fn func(*http.Request) (*url.URL, error)) Option {
	return optionFunc(func(c *config) { c.proxy = fn })
}

// NetDialer replaces the TCP dialer (SOCKS5, a unix socket, custom
// keepalive). Default: net.Dialer with Happy Eyeballs and 15 s keepalive.
func NetDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) Option {
	return optionFunc(func(c *config) { c.dial = fn })
}

// CookieJar sends cookies in the handshake and stores Set-Cookie from the
// responses.
func CookieJar(jar http.CookieJar) Option {
	return optionFunc(func(c *config) { c.jar = jar })
}

// Redirects allows following up to max HTTP redirects (3xx) during the
// handshake. Location http:// and https:// mean ws:// and wss://. Moving
// from wss:// to ws:// is never allowed. On a move to another host
// Authorization (even one set with Header), Cookie and Proxy-Authorization
// are not sent; cookies for the new host come from the CookieJar again.
// Other headers from Header are sent. Default 0: a redirect is an error.
// log.Fatal: max < 0.
func Redirects(max int) Option {
	if max < 0 {
		fatal("Redirects: negative limit %d", max)
	}
	return optionFunc(func(c *config) { c.redirects = max })
}

// SendQueue is the size of the outbound queue (sum of payloads). The limit
// is soft: a message of any size enters an empty queue. Default 4 MiB.
// log.Fatal: bytes <= 0.
func SendQueue(bytes int64) Option {
	if bytes <= 0 {
		fatal("SendQueue: size %d must be positive", bytes)
	}
	return optionFunc(func(c *config) { c.sendQueue = bytes })
}

// MaxFrameSize is the largest frame payload when outbound messages are
// split into frames. It bounds the delay of the automatic Pong: at worst
// MaxFrameSize divided by the link speed (32 KiB at 1 Mbit/s ≈ 0.26 s).
// The server cannot announce a frame size (RFC 6455 has no such
// mechanism); lower it if the server or a proxy in front of it limits
// frames. Inbound frames of any size are accepted.
// Default 32 KiB. log.Fatal: bytes < 125.
func MaxFrameSize(bytes int) Option {
	if bytes < minMaxFrameSize {
		fatal("MaxFrameSize: %d is less than %d", bytes, minMaxFrameSize)
	}
	return optionFunc(func(c *config) { c.maxFrameSize = bytes })
}

// HandshakeTimeout bounds Connect: DNS, TCP, proxy, TLS and the HTTP
// upgrade. Default 10 s. log.Fatal: d <= 0.
func HandshakeTimeout(d time.Duration) Option {
	if d <= 0 {
		fatal("HandshakeTimeout: %v must be positive", d)
	}
	return optionFunc(func(c *config) { c.handshakeTimeout = d })
}

// CloseTimeout bounds closing: sending the rest of the queue, waiting for
// the server's Close and closing the socket. Default 5 s.
// log.Fatal: d <= 0.
func CloseTimeout(d time.Duration) Option {
	if d <= 0 {
		fatal("CloseTimeout: %v must be positive", d)
	}
	return optionFunc(func(c *config) { c.closeTimeout = d })
}

// isToken reports whether s is an HTTP token (RFC 9110 §5.6.2).
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validHeaderValue rejects control characters except horizontal tab.
func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7F {
			return false
		}
	}
	return true
}
