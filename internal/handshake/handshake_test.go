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

package handshake

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/deflate"
	"github.com/pequin/wscl/internal/proxy"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func do(t *testing.T, raw string, cfg *Config) (*Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := Do(ctx, mustURL(t, raw), cfg)
	if res != nil {
		t.Cleanup(func() { res.Conn.Close() })
	}
	return res, err
}

func TestAcceptKeyRFCExample(t *testing.T) {
	// RFC 6455 §1.3.
	if got := acceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("acceptKey = %q", got)
	}
	k, err := base64.StdEncoding.DecodeString(newKey())
	if err != nil || len(k) != 16 {
		t.Errorf("newKey decodes to %d bytes, %v", len(k), err)
	}
	if newKey() == newKey() {
		t.Error("two keys are equal")
	}
}

func TestHandshakeRequestAndResult(t *testing.T) {
	s := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		// 101 and the first frame in one write: the frame must not be lost.
		respond(conn, req, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n"+
			"Sec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: v2.json\r\n"+
			"Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\nX-Server: yes\r\n\r\n\x81\x02hi")
	})
	header := http.Header{"X-Api-Key": {"secret"}, "Origin": {"https://example.com"}}
	res, err := do(t, "ws://"+s.addr+"/stream?x=1&y=%20", &Config{
		Header:       header,
		Subprotocols: []string{"v1.json", "v2.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := s.requests()[0]
	checks := map[string]string{
		"method":                   req.Method,
		"uri":                      req.RequestURI,
		"host":                     req.Host,
		"Upgrade":                  req.Header.Get("Upgrade"),
		"Connection":               req.Header.Get("Connection"),
		"Sec-WebSocket-Version":    req.Header.Get("Sec-WebSocket-Version"),
		"Sec-WebSocket-Protocol":   req.Header.Get("Sec-WebSocket-Protocol"),
		"Sec-WebSocket-Extensions": req.Header.Get("Sec-WebSocket-Extensions"),
		"User-Agent":               req.Header.Get("User-Agent"),
		"X-Api-Key":                req.Header.Get("X-Api-Key"),
		"Origin":                   req.Header.Get("Origin"),
		"proto":                    req.Proto,
	}
	want := map[string]string{
		"method": "GET", "uri": "/stream?x=1&y=%20", "host": s.addr, "Upgrade": "websocket", "Connection": "Upgrade",
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Protocol": "v1.json, v2.json",
		"Sec-WebSocket-Extensions": deflate.Offer, "User-Agent": DefaultUserAgent,
		"X-Api-Key": "secret", "Origin": "https://example.com", "proto": "HTTP/1.1",
	}
	for k, v := range want {
		if checks[k] != v {
			t.Errorf("request %s = %q, want %q", k, checks[k], v)
		}
	}
	if k, err := base64.StdEncoding.DecodeString(req.Header.Get("Sec-WebSocket-Key")); err != nil || len(k) != 16 {
		t.Errorf("Sec-WebSocket-Key %q", req.Header.Get("Sec-WebSocket-Key"))
	}
	if header.Get("Cookie") != "" || len(header) != 2 {
		t.Error("Do modified Config.Header")
	}

	if res.Subprotocol != "v2.json" || !res.Compressed || res.Deflate != (deflate.Params{ClientNoContextTakeover: true, ServerNoContextTakeover: true}) {
		t.Errorf("result %+v", res)
	}
	if res.Header.Get("X-Server") != "yes" {
		t.Error("response header missing")
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(res.Reader, buf); err != nil || string(buf) != "\x81\x02hi" {
		t.Errorf("bytes after 101: %q, %v", buf, err)
	}
}

func TestHandshakeMinimal(t *testing.T) {
	s := serve(t, nil, switching(""))
	res, err := do(t, "ws://"+s.addr, &Config{Header: http.Header{"User-Agent": {"mine"}}})
	if err != nil {
		t.Fatal(err)
	}
	req := s.requests()[0]
	if req.RequestURI != "/" || req.Header.Get("User-Agent") != "mine" || req.Header.Get("Sec-WebSocket-Protocol") != "" || req.Header.Get("Sec-WebSocket-Extensions") != deflate.Offer {
		t.Errorf("request %s %v", req.RequestURI, req.Header)
	}
	if res.Subprotocol != "" || res.Compressed {
		t.Errorf("result %+v", res)
	}
	// After the handshake the reader is unlimited and the deadline cleared.
	if dl := res.Conn.SetReadDeadline(time.Time{}); dl != nil {
		t.Error(dl)
	}
}

func TestHandshakeTLS(t *testing.T) {
	cert, pool := selfSigned(t)
	var gotALPN, gotSNI string
	s := serve(t, cert, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		st := conn.(*tls.Conn).ConnectionState()
		gotALPN, gotSNI = st.NegotiatedProtocol, st.ServerName
		switching("")(t, conn, br, req)
	})
	_, port, _ := net.SplitHostPort(s.addr)
	res, err := do(t, "wss://localhost:"+port+"/ws", &Config{TLS: &tls.Config{RootCAs: pool, NextProtos: []string{"h2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.Conn.(*tls.Conn); !ok {
		t.Errorf("Conn is %T", res.Conn)
	}
	if gotALPN != "http/1.1" || gotSNI != "localhost" {
		t.Errorf("ALPN %q, SNI %q", gotALPN, gotSNI)
	}
	// Without the test root the certificate must be rejected.
	if _, err := do(t, "wss://localhost:"+port+"/ws", &Config{}); err == nil || errors.As(err, new(*ResponseError)) {
		t.Errorf("untrusted certificate: err = %v", err)
	}
}

func TestTLSConfig(t *testing.T) {
	c := tlsConfig(nil, "fe80::1%eth0")
	if c.ServerName != "fe80::1" || c.MinVersion != tls.VersionTLS12 || len(c.NextProtos) != 1 {
		t.Errorf("default config %+v", c)
	}
	tmpl := &tls.Config{ServerName: "other", MinVersion: tls.VersionTLS13}
	c = tlsConfig(tmpl, "host")
	if c == tmpl || c.ServerName != "other" || c.MinVersion != tls.VersionTLS13 {
		t.Errorf("template not respected: %+v", c)
	}
}

func TestResponseErrors(t *testing.T) {
	long := strings.Repeat("x", 3000)
	tests := []struct {
		name     string
		response string
		cfg      Config
		status   int
		want     error
	}{
		{"401 with body", "HTTP/1.1 401 Unauthorized\r\nContent-Length: 3000\r\nWww-Authenticate: Bearer\r\n\r\n" + long, Config{}, 401, ErrStatus},
		{"426", "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n", Config{}, 426, ErrStatus},
		{"200", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", Config{}, 200, ErrStatus},
		{"redirect without Location", "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n", Config{MaxRedirects: 5}, 302, ErrStatus},
		{"wrong accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAA\r\n\r\n", Config{}, 101, ErrAccept},
		{"two accepts", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n", Config{}, 101, ErrAccept},
		{"no accept", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", Config{}, 101, ErrAccept},
		{"no upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n", Config{}, 101, ErrUpgrade},
		{"wrong upgrade", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n", Config{}, 101, ErrUpgrade},
		{"no connection", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n", Config{}, 101, ErrConnection},
		{"HTTP/1.0", "HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n", Config{}, 101, ErrMalformed},
		{"subprotocol not offered", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: chat\r\n\r\n", Config{}, 101, ErrSubprotocol},
		{"foreign subprotocol", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n", Config{Subprotocols: []string{"chat"}}, 101, ErrSubprotocol},
		{"two subprotocols", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: chat\r\n\r\n", Config{Subprotocols: []string{"chat"}}, 101, ErrSubprotocol},
		{"extension not offered", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: x-webkit-deflate-frame\r\n\r\n", Config{}, 101, deflate.ErrNegotiation},
		{"malformed status line", "HTTP/1.1 abc\r\n\r\n", Config{}, 0, ErrMalformed},
		{"too large head", "HTTP/1.1 101 Switching Protocols\r\nX-Pad: " + strings.Repeat("p", MaxResponseHead) + "\r\n\r\n", Config{}, 0, ErrResponseTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
				respond(conn, req, tt.response)
			})
			res, err := do(t, "ws://"+s.addr, &tt.cfg)
			var re *ResponseError
			if res != nil || !errors.As(err, &re) || !errors.Is(err, tt.want) || re.StatusCode != tt.status {
				t.Fatalf("Do = %v, %v; want *ResponseError %d wrapping %v", res, err, tt.status, tt.want)
			}
			if re.Error() == "" {
				t.Error("empty message")
			}
			if tt.status == 401 {
				if len(re.Body) != MaxBody || re.Header.Get("Www-Authenticate") != "Bearer" {
					t.Errorf("body %d bytes, header %v", len(re.Body), re.Header)
				}
			}
		})
	}
}

func TestNetworkErrors(t *testing.T) {
	s := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switch")
	})
	if _, err := do(t, "ws://"+s.addr, &Config{}); err == nil || errors.As(err, new(*ResponseError)) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated response: err = %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if _, err := do(t, "ws://"+addr, &Config{}); err == nil || errors.As(err, new(*ResponseError)) {
		t.Errorf("refused: err = %v", err)
	}

	// A dialer that returns a connection whose writes fail.
	_, err = do(t, "ws://example.com", &Config{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, p := net.Pipe()
		p.Close()
		return c, nil
	}})
	if err == nil {
		t.Error("write to a closed pipe succeeded")
	}
}

var errTestTimeout = errors.New("test timeout")

func TestTimeoutAndCancel(t *testing.T) {
	s := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		_, _ = io.Copy(io.Discard, br) // black hole: never answers, ends when the client closes
	})

	ctx, cancel := context.WithTimeoutCause(context.Background(), 100*time.Millisecond, errTestTimeout)
	defer cancel()
	start := time.Now()
	if _, err := Do(ctx, mustURL(t, "ws://"+s.addr), &Config{}); !errors.Is(err, errTestTimeout) {
		t.Errorf("timeout: err = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("timeout took %v", d)
	}

	errAborted := errors.New("aborted")
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	time.AfterFunc(100*time.Millisecond, func() { cancel2(errAborted) })
	if _, err := Do(ctx2, mustURL(t, "ws://"+s.addr), &Config{}); !errors.Is(err, errAborted) {
		t.Errorf("cancel: err = %v", err)
	}

	// Already cancelled before dialing.
	if _, err := Do(ctx2, mustURL(t, "ws://"+s.addr), &Config{}); !errors.Is(err, errAborted) {
		t.Errorf("cancelled before dial: err = %v", err)
	}
}

func TestCustomDialer(t *testing.T) {
	s := serve(t, nil, switching(""))
	var dialed string
	_, err := do(t, "ws://stream.example.com:9443/x", &Config{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = network + " " + addr
		return net.Dial("tcp", s.addr)
	}})
	if err != nil {
		t.Fatal(err)
	}
	if dialed != "tcp stream.example.com:9443" || s.requests()[0].Host != "stream.example.com:9443" {
		t.Errorf("dialed %q, Host %q", dialed, s.requests()[0].Host)
	}
}

func TestRedirects(t *testing.T) {
	final := serve(t, nil, switching(""))
	var hops []*testServer
	// redirector answers every request with a redirect to location().
	redirector := func(location func() string) *testServer {
		return serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
			respond(conn, req, "HTTP/1.1 302 Found\r\nLocation: "+location()+"\r\nContent-Length: 0\r\n\r\n")
		})
	}
	second := redirector(func() string { return "ws://" + final.addr + "/final?q=1" })
	first := redirector(func() string { return "http://" + second.addr + "/second" })
	hops = append(hops, first, second)

	header := http.Header{"Authorization": {"Bearer t"}, "Cookie": {"a=1"}, "Proxy-Authorization": {"Basic x"}, "X-Api-Key": {"k"}}
	if _, err := do(t, "ws://"+first.addr+"/start", &Config{Header: header, MaxRedirects: 2}); err != nil {
		t.Fatal(err)
	}
	if r := hops[0].requests()[0]; r.Header.Get("Authorization") != "Bearer t" || r.Header.Get("Cookie") != "a=1" {
		t.Errorf("first hop lost credentials: %v", r.Header)
	}
	for _, r := range []*http.Request{hops[1].requests()[0], final.requests()[0]} {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("credentials leaked to another host: %v", r.Header)
		}
		if r.Header.Get("X-Api-Key") != "k" {
			t.Errorf("user header dropped on redirect: %v", r.Header)
		}
	}
	if r := final.requests()[0]; r.RequestURI != "/final?q=1" {
		t.Errorf("final URI %q", r.RequestURI)
	}

	// Too many redirects.
	_, err := do(t, "ws://"+first.addr+"/start", &Config{MaxRedirects: 1})
	var re *ResponseError
	if !errors.As(err, &re) || !errors.Is(err, ErrRedirect) || re.StatusCode != 302 {
		t.Errorf("limit 1: err = %v", err)
	}
	// Redirects disabled by default.
	if _, err := do(t, "ws://"+first.addr+"/start", &Config{}); !errors.Is(err, ErrRedirect) {
		t.Errorf("limit 0: err = %v", err)
	}
}

func TestRedirectSameHostKeepsCredentials(t *testing.T) {
	var s *testServer
	s = serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		if req.URL.Path == "/old" {
			respond(conn, req, "HTTP/1.1 308 Permanent Redirect\r\nLocation: /new\r\n\r\n")
			return
		}
		switching("")(t, conn, br, req)
	})
	if _, err := do(t, "ws://"+s.addr+"/old", &Config{Header: http.Header{"Authorization": {"Bearer t"}}, MaxRedirects: 1}); err != nil {
		t.Fatal(err)
	}
	if r := s.requests()[1]; r.URL.Path != "/new" || r.Header.Get("Authorization") != "Bearer t" {
		t.Errorf("same-host redirect: %s %v", r.URL.Path, r.Header)
	}
}

func TestRedirectTarget(t *testing.T) {
	cur := mustURL(t, "wss://a.example/x/y")
	tests := []struct {
		location, want string
		err            bool
	}{
		{"/z", "wss://a.example/z", false},
		{"z", "wss://a.example/x/z", false},
		{"https://b.example/p#frag", "wss://b.example/p", false},
		{"wss://b.example:8443", "wss://b.example:8443", false},
		{"ws://b.example", "", true},   // downgrade
		{"http://b.example", "", true}, // downgrade through http
		{"ftp://b.example", "", true},
		{"wss://user:pass@b.example", "", true},
		{"wss://b.example:99999", "", true},
		{"%zz", "", true},
	}
	for _, tt := range tests {
		got, err := redirectTarget(cur, tt.location)
		if (err != nil) != tt.err || (err == nil && got.String() != tt.want) {
			t.Errorf("redirectTarget(%q) = %v, %v; want %q", tt.location, got, err, tt.want)
		}
		if err != nil && !errors.Is(err, ErrRedirect) {
			t.Errorf("redirectTarget(%q) error %v does not wrap ErrRedirect", tt.location, err)
		}
	}
	if got, err := redirectTarget(mustURL(t, "ws://a.example"), "https://b.example"); err != nil || got.String() != "wss://b.example" {
		t.Errorf("ws → https upgrade: %v, %v", got, err)
	}
}

func TestCookies(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var s *testServer
	s = serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		if req.URL.Path == "/login" {
			respond(conn, req, "HTTP/1.1 302 Found\r\nSet-Cookie: session=abc; Path=/\r\nLocation: /ws\r\n\r\n")
			return
		}
		switching("Set-Cookie: seen=1; Path=/\r\n")(t, conn, br, req)
	})
	cfg := &Config{Jar: jar, MaxRedirects: 1, Header: http.Header{"Cookie": {"mine=1"}}}
	if _, err := do(t, "ws://"+s.addr+"/login", cfg); err != nil {
		t.Fatal(err)
	}
	if got := s.requests()[1].Header.Get("Cookie"); got != "mine=1; session=abc" {
		t.Errorf("second request Cookie %q", got)
	}
	if _, err := do(t, "ws://"+s.addr+"/ws", &Config{Jar: jar}); err != nil {
		t.Fatal(err)
	}
	if got := s.requests()[2].Header.Get("Cookie"); !strings.Contains(got, "session=abc") || !strings.Contains(got, "seen=1") {
		t.Errorf("cookies from 101 not stored: %q", got)
	}
}

func TestProxy(t *testing.T) {
	target := serve(t, nil, switching(""))
	p := newConnectProxy(t, nil)
	var seen *http.Request
	cfg := &Config{Proxy: func(r *http.Request) (*url.URL, error) {
		seen = r
		return url.Parse("http://u:p@" + p.addr)
	}}
	if _, err := do(t, "ws://"+target.addr+"/ws", cfg); err != nil {
		t.Fatal(err)
	}
	if seen.URL.Scheme != "http" || seen.URL.Host != target.addr {
		t.Errorf("proxy func got %v", seen.URL)
	}
	if auth := <-p.auth; auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")) {
		t.Errorf("Proxy-Authorization %q", auth)
	}
	if got := p.requests()[0].Host; got != target.addr {
		t.Errorf("CONNECT %q", got)
	}

	// Direct connection when the function returns nil.
	if _, err := do(t, "ws://"+target.addr, &Config{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }}); err != nil {
		t.Fatal(err)
	}

	errNoProxy := errors.New("no proxy")
	tests := []struct {
		name string
		fn   func(*http.Request) (*url.URL, error)
		want error
	}{
		{"func error", func(*http.Request) (*url.URL, error) { return nil, errNoProxy }, errNoProxy},
		{"socks", func(*http.Request) (*url.URL, error) { return url.Parse("socks5://" + p.addr) }, proxy.ErrScheme},
	}
	for _, tt := range tests {
		if _, err := do(t, "ws://"+target.addr, &Config{Proxy: tt.fn}); !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want %v", tt.name, err, tt.want)
		}
	}

	// https proxy: TLS to the proxy fails against a plain proxy.
	if _, err := do(t, "ws://"+target.addr, &Config{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("https://" + p.addr) }}); err == nil {
		t.Error("TLS to a plain proxy succeeded")
	}
	// Refused CONNECT.
	refuse := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\n\r\n")
	})
	if _, err := do(t, "ws://"+target.addr, &Config{Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://" + refuse.addr) }}); !errors.Is(err, proxy.ErrRefused) {
		t.Errorf("refused: err = %v", err)
	}
}

func TestHTTPSProxy(t *testing.T) {
	cert, pool := selfSigned(t)
	target := serve(t, nil, switching(""))
	p := newConnectProxy(t, cert)
	_, port, _ := net.SplitHostPort(p.addr)
	cfg := &Config{
		TLS:   &tls.Config{RootCAs: pool, ServerName: "target.example"},
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("https://localhost:" + port) },
	}
	if _, err := do(t, "ws://"+target.addr, cfg); err != nil {
		t.Fatal(err)
	}
	if got := p.requests()[0].Host; got != target.addr {
		t.Errorf("CONNECT %q", got)
	}
}

func TestProxyFromEnvironmentSeesHTTPScheme(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("NO_PROXY", "")
	var got *url.URL
	_, _ = Do(context.Background(), mustURL(t, "wss://stream.example.com"), &Config{
		Proxy: func(r *http.Request) (*url.URL, error) {
			// ProxyFromEnvironment reads the environment once per process.
			got, _ = http.ProxyFromEnvironment(r)
			return nil, errors.New("stop")
		},
	})
	if got == nil || got.Host != "proxy.invalid:3128" {
		t.Errorf("ProxyFromEnvironment for wss = %v", got)
	}
}

func TestSwitchReader(t *testing.T) {
	s := &switchReader{r: strings.NewReader("abcdef"), n: 4}
	buf := make([]byte, 10)
	if n, _ := s.Read(buf); n != 4 {
		t.Errorf("limited read %d", n)
	}
	if _, err := s.Read(buf); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("over limit: %v", err)
	}
	s.n = -1
	if n, _ := s.Read(buf); n != 2 {
		t.Errorf("unlimited read %d", n)
	}
}

// FuzzHandshakeResponse feeds arbitrary bytes as the server's response.
// "{ACCEPT}" in the input is replaced with the correct accept value.
func FuzzHandshakeResponse(f *testing.F) {
	f.Add([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=9\r\nSec-WebSocket-Protocol: chat\r\n\r\n\x81\x00"))
	f.Add([]byte("HTTP/1.1 302 Found\r\nLocation: ws://x/\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nhello"))
	f.Fuzz(func(t *testing.T, response []byte) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			raw := bytes.ReplaceAll(response, []byte("{ACCEPT}"), []byte(acceptKey(req.Header.Get("Sec-WebSocket-Key"))))
			_, _ = server.Write(raw)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, err := Do(ctx, mustURL(t, "ws://example.com/"), &Config{
			Subprotocols: []string{"chat"},
			MaxRedirects: 0,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return client, nil
			},
		})
		if err != nil {
			client.Close()
			return
		}
		defer res.Conn.Close()
		if !bytes.Contains(response, []byte("{ACCEPT}")) {
			t.Fatal("handshake succeeded without a correct Sec-WebSocket-Accept")
		}
		if res.Subprotocol != "" && res.Subprotocol != "chat" {
			t.Fatalf("subprotocol %q", res.Subprotocol)
		}
	})
}

// A server may answer with a status and keep the body open. The status must
// come out all the same, and soon: 429 and 418 tell the client to stop.
func TestStatusWithOpenBody(t *testing.T) {
	s := serve(t, nil, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		_, _ = io.WriteString(conn, "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\nslow down")
		_, _ = io.Copy(io.Discard, br)
	})
	for name, limit := range map[string]time.Duration{"body timeout": 20 * time.Second, "handshake timeout": BodyTimeout / 3} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeoutCause(context.Background(), limit, errTestTimeout)
			defer cancel()
			start := time.Now()
			_, err := Do(ctx, mustURL(t, "ws://"+s.addr), &Config{})
			var re *ResponseError
			if !errors.As(err, &re) || re.StatusCode != 429 || re.Header.Get("Retry-After") != "60" || string(re.Body) != "slow down" {
				t.Fatalf("err = %v, want 429 with its body", err)
			}
			if d := time.Since(start); d > min(limit, BodyTimeout)+2*time.Second {
				t.Errorf("it took %v", d)
			}
		})
	}
	t.Run("abort", func(t *testing.T) {
		aborted := errors.New("aborted")
		ctx, cancel := context.WithCancelCause(context.Background())
		time.AfterFunc(BodyTimeout/3, func() { cancel(aborted) })
		if _, err := Do(ctx, mustURL(t, "ws://"+s.addr), &Config{}); !errors.Is(err, aborted) {
			t.Errorf("err = %v, want the cause of the cancellation", err)
		}
	})
}

// Some servers send the header without a value when no subprotocol was
// offered.
func TestEmptySubprotocol(t *testing.T) {
	s := serve(t, nil, switching("Sec-WebSocket-Protocol: \r\n"))
	res, err := do(t, "ws://"+s.addr, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Conn.Close()
	if res.Subprotocol != "" {
		t.Errorf("subprotocol %q", res.Subprotocol)
	}
}
