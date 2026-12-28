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
	"errors"
	"net"
	"strings"
	"testing"
)

func TestParseURLValid(t *testing.T) {
	tests := map[string]string{
		"ws://example.com":                     "example.com:80",
		"wss://example.com":                    "example.com:443",
		"WSS://Example.com/path":               "Example.com:443",
		"wss://stream.binance.com:9443/stream": "stream.binance.com:9443",
		"ws://127.0.0.1:1/":                    "127.0.0.1:1",
		"ws://[::1]:65535/x?y=z":               "[::1]:65535",
		"wss://[fe80::1%25eth0]/":              "[fe80::1%eth0]:443",
		"ws://example.com/a%20b?q=%3F":         "example.com:80",
		"ws://my_host-1.local:8080":            "my_host-1.local:8080",
		"ws://пример.рф/":                      "пример.рф:80",
	}
	for raw, addr := range tests {
		u, err := ParseURL(raw)
		if err != nil {
			t.Errorf("ParseURL(%q): %v", raw, err)
			continue
		}
		if got := Addr(u); got != addr {
			t.Errorf("Addr(%q) = %q, want %q", raw, got, addr)
		}
	}
}

func TestParseURLInvalid(t *testing.T) {
	tests := []string{
		"", "example.com", "http://example.com", "https://example.com", "ftp://example.com",
		"ws:example.com", "ws://", "ws:///path", "ws://:80", "ws://example.com:", "ws://example.com:0",
		"ws://example.com:65536", "ws://example.com:http", "ws://user@example.com", "ws://user:pass@example.com",
		"ws://example.com/#frag", "ws://example.com#", "ws://exa mple.com", "ws://example.com/a b",
		" ws://example.com", "ws://example.com\n", "ws://example.com/\t", "ws://example.com/\x7f",
		"ws://[::1", "ws://example.com/%zz", "ws://]0", "ws://[zz]", "ws://[1.2.3.4]", "ws://ex!ample.com",
		"ws://ex%41mple.com", "ws://a,b",
	}
	for _, raw := range tests {
		if u, err := ParseURL(raw); err == nil || !errors.Is(err, ErrURL) {
			t.Errorf("ParseURL(%q) = %v, %v; want ErrURL", raw, u, err)
		}
	}
}

func TestHTTPURL(t *testing.T) {
	for raw, want := range map[string]string{"ws://h/p?q": "http://h/p?q", "wss://h:1": "https://h:1"} {
		u := mustURL(t, raw)
		if got := httpURL(u).String(); got != want {
			t.Errorf("httpURL(%s) = %s", raw, got)
		}
		if u.String() != strings.ToLower(raw) && u.String() != raw {
			t.Errorf("httpURL modified its argument: %s", u)
		}
	}
}

func FuzzURL(f *testing.F) {
	for _, s := range []string{"ws://example.com", "wss://[::1]:443/x?y", "ws://u@h", "ws://h:0", "ws://h/#f", "ws://h/ x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := ParseURL(raw)
		if err != nil {
			if !errors.Is(err, ErrURL) {
				t.Fatalf("error %v does not wrap ErrURL", err)
			}
			return
		}
		if u.Scheme != "ws" && u.Scheme != "wss" || u.User != nil || u.Fragment != "" || u.Hostname() == "" {
			t.Fatalf("accepted invalid URL %q: %+v", raw, u)
		}
		if strings.ContainsAny(raw, " \t\r\n#") {
			t.Fatalf("accepted %q", raw)
		}
		host, port, err := net.SplitHostPort(Addr(u))
		if err != nil || host == "" || port == "" {
			t.Fatalf("Addr(%q) = %q: %v", raw, Addr(u), err)
		}
	})
}
