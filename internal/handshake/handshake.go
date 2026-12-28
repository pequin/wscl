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

// Package handshake opens a WebSocket connection: TCP (or a custom dialer),
// an optional HTTP CONNECT proxy, TLS for wss, and the HTTP/1.1 Upgrade
// (RFC 6455 §4.1), following redirects if allowed.
package handshake

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/proxy"
)

const (
	// MaxResponseHead limits the size of the handshake response head.
	MaxResponseHead = 1 << 20

	// MaxBody is how much of a non-101 response body is kept.
	MaxBody = 1 << 10

	// BodyTimeout is how long the body of a non-101 response is waited for.
	BodyTimeout = time.Second

	// ReadBufferSize is the size of the buffered reader handed to the
	// session.
	ReadBufferSize = 32 << 10

	// DefaultUserAgent is sent unless Config.Header sets User-Agent.
	DefaultUserAgent = "wscl"

	acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// Response validation errors, wrapped in *ResponseError.
var (
	ErrStatus           = errors.New("handshake: unexpected status")
	ErrUpgrade          = errors.New("handshake: missing Upgrade: websocket")
	ErrConnection       = errors.New("handshake: missing Connection: upgrade")
	ErrAccept           = errors.New("handshake: wrong Sec-WebSocket-Accept")
	ErrSubprotocol      = errors.New("handshake: subprotocol was not offered")
	ErrRedirect         = errors.New("handshake: redirect not followed")
	ErrResponseTooLarge = errors.New("handshake: response head too large")
	ErrMalformed        = errors.New("handshake: malformed response")
)

// Config describes how to connect. The zero value connects directly with
// net.Dialer defaults and no redirects. permessage-deflate is always
// offered; the server decides whether to use it.
type Config struct {
	Header       http.Header // user headers in canonical form
	Subprotocols []string
	TLS          *tls.Config // template for wss; cloned
	Proxy        func(*http.Request) (*url.URL, error)
	Dial         func(ctx context.Context, network, addr string) (net.Conn, error)
	Jar          http.CookieJar
	MaxRedirects int
}

// Result is an established WebSocket connection.
type Result struct {
	Conn        net.Conn
	Reader      *bufio.Reader // holds any bytes the server sent right after 101
	Header      http.Header   // response header
	Subprotocol string
	Compressed  bool // permessage-deflate negotiated
	Deflate     deflate.Params
}

// ResponseError reports a response other than a valid 101: the status, the
// header and the beginning of the body as received, and the reason.
type ResponseError struct {
	StatusCode int // 0 if no response head was parsed
	Header     http.Header
	Body       []byte
	Err        error
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("handshake: HTTP %d: %v", e.StatusCode, e.Err)
}

func (e *ResponseError) Unwrap() error { return e.Err }

// Do connects to u. ctx bounds the whole handshake, redirects included;
// when ctx is done, Do returns context.Cause(ctx). Network errors are
// returned as they are; problems with the server's response are returned
// as *ResponseError.
func Do(ctx context.Context, u *url.URL, cfg *Config) (*Result, error) {
	target := u
	for hop := 0; ; hop++ {
		header := cfg.Header.Clone()
		if header == nil {
			header = http.Header{}
		}
		if Addr(target) != Addr(u) {
			// D23: credentials stay with the host they were meant for.
			header.Del("Authorization")
			header.Del("Cookie")
			header.Del("Proxy-Authorization")
		}
		res, redirect, err := attempt(ctx, target, header, cfg)
		if err != nil {
			return nil, err
		}
		if redirect == nil {
			return res, nil
		}
		next, err := redirectTarget(target, redirect.Header.Get("Location"))
		if err == nil && hop >= cfg.MaxRedirects {
			err = fmt.Errorf("%w: limit is %d", ErrRedirect, cfg.MaxRedirects)
		}
		if err != nil {
			redirect.Err = err
			return nil, redirect
		}
		target = next
	}
}

// redirectTarget resolves Location against the current URL and maps
// http(s) to ws(s). Moving from wss to ws is never allowed.
func redirectTarget(cur *url.URL, location string) (*url.URL, error) {
	next, err := cur.Parse(location)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Location %q: %w", ErrRedirect, location, err)
	}
	switch next.Scheme {
	case "http":
		next.Scheme = "ws"
	case "https":
		next.Scheme = "wss"
	}
	next.Fragment, next.RawFragment = "", ""
	if err := check(next); err != nil {
		return nil, fmt.Errorf("%w: Location %q: %w", ErrRedirect, location, err)
	}
	if cur.Scheme == "wss" && next.Scheme == "ws" {
		return nil, fmt.Errorf("%w: Location %q downgrades wss to ws", ErrRedirect, location)
	}
	return next, nil
}

// attempt performs one request. It returns a result, or a redirect
// response to follow, or an error.
func attempt(ctx context.Context, u *url.URL, header http.Header, cfg *Config) (_ *Result, redirect *ResponseError, err error) {
	hu := httpURL(u)
	if cfg.Jar != nil {
		cookies := cfg.Jar.Cookies(hu)
		if len(cookies) > 0 {
			vals := slices.Clone(header.Values("Cookie"))
			for _, c := range cookies {
				vals = append(vals, c.Name+"="+c.Value)
			}
			header.Set("Cookie", strings.Join(vals, "; "))
		}
	}

	var proxyURL *url.URL
	if cfg.Proxy != nil {
		req := &http.Request{Method: http.MethodGet, URL: hu, Header: header, Host: u.Host, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}
		if proxyURL, err = cfg.Proxy(req); err != nil {
			return nil, nil, err
		}
	}
	dialAddr := Addr(u)
	if proxyURL != nil {
		if dialAddr, err = proxy.Addr(proxyURL); err != nil {
			return nil, nil, err
		}
	}

	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext
	}
	conn, err := dial(ctx, "tcp", dialAddr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, context.Cause(ctx)
		}
		return nil, nil, err
	}

	// From here on every blocking call is bounded by ctx: when ctx ends
	// (deadline or cancellation), the connection deadline moves to the
	// past. The deadline is set only after ctx is done, so an I/O timeout
	// always comes with ctx.Err() != nil and maps to context.Cause.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	ok := false
	defer func() {
		switch {
		case !stop() && err == nil:
			// ctx ended while finishing: the deadline is in the past.
			err = context.Cause(ctx)
		case err != nil && ctx.Err() != nil:
			// A response that has arrived tells more than the timeout, which
			// then came while the body was being read.
			var re *ResponseError
			if !errors.As(err, &re) || ctx.Err() != context.DeadlineExceeded {
				err = context.Cause(ctx)
			}
		}
		if err != nil {
			ok = false
		}
		if !ok {
			_ = conn.Close()
		} else {
			_ = conn.SetDeadline(time.Time{})
		}
	}()

	if proxyURL != nil {
		if proxyURL.Scheme == "https" {
			// Like net/http, the TLS template also applies to the proxy.
			pc := tlsConfig(cfg.TLS, proxyURL.Hostname())
			pc.ServerName = hostOnly(proxyURL.Hostname())
			tc := tls.Client(conn, pc)
			if err = tc.HandshakeContext(ctx); err != nil {
				return nil, nil, err
			}
			conn = tc
		}
		if err = proxy.Connect(conn, Addr(u), proxyURL); err != nil {
			return nil, nil, err
		}
	}
	if u.Scheme == "wss" {
		tc := tls.Client(conn, tlsConfig(cfg.TLS, u.Hostname()))
		if err = tc.HandshakeContext(ctx); err != nil {
			return nil, nil, err
		}
		conn = tc
	}

	key := newKey()
	if _, err = conn.Write(buildRequest(u, header, key, cfg)); err != nil {
		return nil, nil, err
	}

	lr := &switchReader{r: conn, n: MaxResponseHead}
	br := bufio.NewReaderSize(lr, ReadBufferSize)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		switch {
		case lr.n <= 0:
			return nil, nil, &ResponseError{Err: fmt.Errorf("%w: more than %d bytes", ErrResponseTooLarge, MaxResponseHead)}
		case isNetError(err):
			return nil, nil, err
		}
		return nil, nil, &ResponseError{Err: fmt.Errorf("%w: %w", ErrMalformed, err)}
	}
	if cfg.Jar != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			cfg.Jar.SetCookies(hu, cookies)
		}
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// The body is a diagnostic. A server may keep it open for as long as
		// it likes: take what comes soon.
		_ = conn.SetReadDeadline(time.Now().Add(BodyTimeout))
		if ctx.Err() != nil {
			_ = conn.SetReadDeadline(time.Unix(1, 0)) // ctx ended just before
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
		re := &ResponseError{StatusCode: resp.StatusCode, Header: resp.Header, Body: body, Err: fmt.Errorf("%w %s", ErrStatus, resp.Status)}
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			if resp.Header.Get("Location") != "" {
				return nil, re, nil
			}
		}
		return nil, nil, re
	}

	res := &Result{Header: resp.Header}
	fail := func(e error) (*Result, *ResponseError, error) {
		return nil, nil, &ResponseError{StatusCode: resp.StatusCode, Header: resp.Header, Err: e}
	}
	switch {
	case !resp.ProtoAtLeast(1, 1):
		return fail(fmt.Errorf("%w: protocol %s", ErrMalformed, resp.Proto))
	case !hasToken(resp.Header, "Upgrade", "websocket"):
		return fail(ErrUpgrade)
	case !hasToken(resp.Header, "Connection", "upgrade"):
		return fail(ErrConnection)
	case resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) || len(resp.Header.Values("Sec-WebSocket-Accept")) != 1:
		return fail(ErrAccept)
	}
	switch protos := resp.Header.Values("Sec-WebSocket-Protocol"); {
	case len(protos) > 1:
		return fail(fmt.Errorf("%w: %d values", ErrSubprotocol, len(protos)))
	case len(protos) == 1 && strings.TrimSpace(protos[0]) != "": // some servers send it empty: none
		res.Subprotocol = strings.TrimSpace(protos[0])
		if !slices.Contains(cfg.Subprotocols, res.Subprotocol) {
			return fail(fmt.Errorf("%w: %q", ErrSubprotocol, res.Subprotocol))
		}
	}
	if res.Deflate, res.Compressed, err = deflate.Negotiate(resp.Header.Values("Sec-WebSocket-Extensions")); err != nil {
		return fail(err)
	}

	lr.n = -1 // the head is read; the session reads without limit
	res.Conn, res.Reader = conn, br
	ok = true
	return res, nil, nil
}

// buildRequest returns the upgrade request (RFC 6455 §4.1). User headers
// are written in sorted order after the protocol headers.
func buildRequest(u *url.URL, header http.Header, key string, cfg *Config) []byte {
	b := make([]byte, 0, 512)
	line := func(name, value string) {
		b = append(b, name...)
		b = append(b, ": "...)
		b = append(b, value...)
		b = append(b, "\r\n"...)
	}
	b = append(b, "GET "...)
	b = append(b, u.RequestURI()...)
	b = append(b, " HTTP/1.1\r\n"...)
	line("Host", u.Host)
	line("Upgrade", "websocket")
	line("Connection", "Upgrade")
	line("Sec-WebSocket-Key", key)
	line("Sec-WebSocket-Version", "13")
	if len(cfg.Subprotocols) > 0 {
		line("Sec-WebSocket-Protocol", strings.Join(cfg.Subprotocols, ", "))
	}
	line("Sec-WebSocket-Extensions", deflate.Offer)
	if header.Get("User-Agent") == "" {
		line("User-Agent", DefaultUserAgent)
	}
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, v := range header[name] {
			line(name, v)
		}
	}
	return append(b, "\r\n"...)
}

// newKey returns a random Sec-WebSocket-Key.
func newKey() string {
	var k [16]byte
	_, _ = rand.Read(k[:]) // crypto/rand.Read never returns an error
	return base64.StdEncoding.EncodeToString(k[:])
}

// acceptKey computes Sec-WebSocket-Accept for key (RFC 6455 §4.2.2).
func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

// hasToken reports whether a comma-separated header contains token,
// ignoring case.
func hasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// tlsConfig clones the template and fills ServerName, the minimum version
// and ALPN. HTTP/2 must not be negotiated: the upgrade is HTTP/1.1.
func tlsConfig(tmpl *tls.Config, host string) *tls.Config {
	c := &tls.Config{}
	if tmpl != nil {
		c = tmpl.Clone()
	}
	if c.ServerName == "" {
		c.ServerName = hostOnly(host)
	}
	if c.MinVersion == 0 {
		c.MinVersion = tls.VersionTLS12
	}
	c.NextProtos = []string{"http/1.1"}
	return c
}

// hostOnly strips an IPv6 zone, which is not part of a certificate name.
func hostOnly(host string) string {
	if before, _, ok := strings.Cut(host, "%"); ok {
		return before
	}
	return host
}

func isNetError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

// switchReader limits reading to n bytes while n >= 0; n < 0 means no
// limit. The handshake sets n to -1 once the response head is read.
type switchReader struct {
	r io.Reader
	n int64
}

func (s *switchReader) Read(p []byte) (int, error) {
	if s.n < 0 {
		return s.r.Read(p)
	}
	if s.n == 0 {
		return 0, ErrResponseTooLarge
	}
	if int64(len(p)) > s.n {
		p = p[:s.n]
	}
	n, err := s.r.Read(p)
	s.n -= int64(n)
	return n, err
}
