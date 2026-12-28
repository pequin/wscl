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
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ErrURL reports an invalid WebSocket URL.
var ErrURL = errors.New("handshake: invalid URL")

// ParseURL parses and validates a WebSocket URL: scheme ws or wss, a
// non-empty host, an optional port from 1 to 65535; userinfo, a fragment,
// whitespace and control characters are not allowed.
func ParseURL(raw string) (*url.URL, error) {
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= ' ' || c == 0x7F {
			return nil, fmt.Errorf("%w %q: whitespace or control character at offset %d", ErrURL, raw, i)
		}
	}
	if strings.IndexByte(raw, '#') >= 0 {
		return nil, fmt.Errorf("%w %q: fragment is not allowed", ErrURL, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrURL, err)
	}
	if err := check(u); err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrURL, raw, err)
	}
	return u, nil
}

// check validates a parsed URL; it is shared with redirect targets.
func check(u *url.URL) error {
	switch {
	case u.Scheme != "ws" && u.Scheme != "wss":
		return fmt.Errorf("scheme must be ws or wss, got %q", u.Scheme)
	case u.Opaque != "":
		return errors.New("opaque URL")
	case u.User != nil:
		return errors.New("userinfo is not allowed")
	case u.Hostname() == "":
		return errors.New("empty host")
	case strings.HasSuffix(u.Host, ":"):
		return errors.New("empty port")
	case !validHost(u):
		return fmt.Errorf("invalid host %q", u.Hostname())
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
	}
	return nil
}

// validHost accepts an IPv6 literal in brackets, an IPv4 address or a
// name of letters, digits, '-', '.', '_' and non-ASCII bytes (IDN).
func validHost(u *url.URL) bool {
	h := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		return strings.Contains(h, ":") && net.ParseIP(hostOnly(h)) != nil
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c >= 0x80:
		default:
			return false
		}
	}
	return true
}

// Addr returns the host:port to dial for u, with the default port 80 for ws
// and 443 for wss.
func Addr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "wss" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// httpURL returns a copy of u with the scheme mapped to http or https. Cookie
// jars and proxy selection (http.ProxyFromEnvironment) only know these.
func httpURL(u *url.URL) *url.URL {
	c := *u
	c.Scheme = "http"
	if u.Scheme == "wss" {
		c.Scheme = "https"
	}
	return &c
}
