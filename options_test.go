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
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pequin/wscl/internal/wstest"
)

// readQueue overrides the inbound queue size; tests only.
func readQueue(bytes int64) Option {
	return optionFunc(func(c *config) { c.readQueue = bytes })
}

// idleCompressor overrides how long an unused compressor is kept; tests only.
func idleCompressor(d time.Duration) Option {
	return optionFunc(func(c *config) { c.compressIdle = d })
}

// fatalError is what fatal panics with in tests.
type fatalError string

// mustFatal runs fn with fatal replaced by a panic and returns the
// message; the test fails if fn does not call fatal.
func mustFatal(t *testing.T, fn func()) (msg string) {
	t.Helper()
	saved := fatal
	fatal = func(format string, args ...any) { panic(fatalError(fmt.Sprintf(format, args...))) }
	defer func() {
		fatal = saved
		r := recover()
		f, ok := r.(fatalError)
		if !ok {
			if r != nil {
				panic(r)
			}
			t.Fatal("fatal was not called")
		}
		msg = string(f)
	}()
	fn()
	return ""
}

// copyOf copies *ws the way a user's value copy would; through reflect so
// that vet does not object.
func copyOf(ws *WebSocket) *WebSocket {
	c := reflect.New(reflect.TypeFor[WebSocket]())
	c.Elem().Set(reflect.ValueOf(ws).Elem())
	return c.Interface().(*WebSocket)
}

func TestFatal(t *testing.T) {
	ws := New("ws://example.com/")
	var zero WebSocket
	var nilWS *WebSocket
	tests := map[string]func(){
		"New bad url":               func() { New("http://example.com/") },
		"New nil option":            func() { New("ws://example.com/", nil) },
		"nil WebSocket":             func() { nilWS.IsConnected() },
		"zero WebSocket":            func() { zero.Connect() },
		"copied WebSocket":          func() { copyOf(ws).Abort() },
		"zero Sender":               func() { Sender{}.Pending() },
		"zero Listener":             func() { Listener{}.Text(nil) },
		"bad close code":            func() { ws.DisconnectWith(1005, "") },
		"long reason":               func() { ws.DisconnectWith(CloseNormal, strings.Repeat("x", 124)) },
		"reason not UTF-8":          func() { ws.DisconnectWith(CloseNormal, "\xff") },
		"long Ping":                 func() { ws.Send.Ping(make([]byte, 126)) },
		"long Pong":                 func() { ws.Send.Pong(make([]byte, 126)) },
		"header name":               func() { Header("bad name", "v") },
		"header value":              func() { Header("X-A", "a\nb") },
		"header DEL":                func() { Header("X-A", "a\x7f") },
		"reserved header":           func() { Header("sec-websocket-key", "x") },
		"zero Headers":              func() { (&Headers{}).Set("A", "b") },
		"nil Headers in New":        func() { New("ws://example.com/", (*Headers)(nil)) },
		"empty subprotocol":         func() { Subprotocols("") },
		"bad subprotocol":           func() { Subprotocols("a b") },
		"duplicate subprotocol":     func() { Subprotocols("a", "a") },
		"negative Redirects":        func() { Redirects(-1) },
		"zero SendQueue":            func() { SendQueue(0) },
		"small MaxFrameSize":        func() { MaxFrameSize(124) },
		"zero HandshakeTimeout":     func() { HandshakeTimeout(0) },
		"negative CloseTimeout":     func() { CloseTimeout(-time.Second) },
		"ws URL with user info":     func() { New("ws://u:p@example.com/") },
		"zero WebSocket Disconnect": func() { zero.Disconnect() },
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			if msg := mustFatal(t, fn); msg == "" {
				t.Fatal("empty message")
			}
		})
	}
}

func TestOptionsApplied(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	tlsCfg := &tls.Config{ServerName: "x"}
	proxy := func(*http.Request) (*url.URL, error) { return nil, nil }
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	ws := New("wss://example.com/",
		TLSConfig(tlsCfg), Proxy(proxy), NetDialer(dial), CookieJar(jar), Redirects(2),
		readQueue(1), SendQueue(2), MaxFrameSize(200),
		HandshakeTimeout(time.Second), CloseTimeout(2*time.Second), TLSConfig(nil), TLSConfig(tlsCfg))
	c := ws.cfg
	switch {
	case c.tls == tlsCfg || c.tls.ServerName != "x":
		t.Error("TLSConfig is not a clone")
	case c.proxy == nil, c.dial == nil, c.jar != jar, c.redirects != 2:
		t.Error("network options")
	case c.readQueue != 1, c.sendQueue != 2, c.maxFrameSize != 200:
		t.Error("sizes")
	case c.handshakeTimeout != time.Second, c.closeTimeout != 2*time.Second:
		t.Error("timeouts")
	}
	d := New("ws://example.com/").cfg
	if d.readQueue != readQueueSize ||
		d.maxFrameSize != defaultMaxFrameSize || d.closeTimeout != defaultCloseTimeout {
		t.Errorf("defaults: %+v", d)
	}
}

func TestHeaders(t *testing.T) {
	noLeaks(t)
	got := make(chan http.Header, 1)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		got <- c.Request.Header
		c.Drain()
	})
	h := Header("x-api-key", "k1").Set("Origin", "https://example.com")
	ws := New(srv.URL, h, Header("X-Api-Key", "k2").Set("X-Tab", "a\tb"))
	h.Set("X-Late", "1") // after New: not sent
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	r := recv(t, got)
	if r.Get("X-Api-Key") != "k2" || r.Get("Origin") != "https://example.com" || r.Get("X-Tab") != "a\tb" ||
		r.Get("X-Late") != "" || r.Get("User-Agent") != "wscl" {
		t.Fatalf("request header: %v", r)
	}
}

func TestSendControl(t *testing.T) {
	noLeaks(t)
	got := make(chan string, 4)
	srv := wstest.NewServer(t, wstest.Config{}, func(c *wstest.Conn) {
		for range 2 {
			m, err := c.ReadMessage()
			if err != nil {
				return
			}
			got <- fmt.Sprintf("%d:%s", m.Opcode, m.Payload)
		}
		_ = c.WriteFrame(wstest.Frame{Fin: true, Opcode: 0xA, Payload: []byte("unsolicited")})
		c.Drain()
	})
	ws := New(srv.URL)
	pong := make(chan string, 1)
	ws.Listen.Pong(func(msg []byte) { pong <- string(msg) })
	_ = ws.Send.Text([]byte("data"))
	if err := ws.Send.Ping([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := ws.Connect(); err != nil {
		t.Fatal(err)
	}
	defer ws.Abort()
	// The Ping overtakes the data message queued before it.
	if a, b := recv(t, got), recv(t, got); a != "9:hi" || b != "1:data" {
		t.Fatalf("order: %s, %s", a, b)
	}
	if p := recv(t, pong); p != "unsolicited" {
		t.Fatalf("Pong callback: %q", p)
	}
	if err := ws.Send.Pong([]byte("p")); err != nil {
		t.Fatal(err)
	}
	ws.Listen.Pong(nil) // removing a callback is allowed
}

func TestSendQueueFull(t *testing.T) {
	ws := New("ws://example.com/", SendQueue(10))
	if err := ws.Send.Binary(make([]byte, 100)); err != nil {
		t.Fatalf("a message of any size enters an empty queue: %v", err)
	}
	if err := ws.Send.Binary([]byte{1}); err != ErrSendQueueFull {
		t.Fatalf("Send = %v", err)
	}
	if n := ws.Send.Clear(); n != 1 {
		t.Fatalf("Clear = %d", n)
	}
}
