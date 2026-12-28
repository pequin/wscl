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

// Package deflate implements the permessage-deflate extension (RFC 7692):
// negotiation through Sec-WebSocket-Extensions and per-message compression
// and decompression with or without context takeover.
package deflate

import (
	"errors"
	"fmt"
	"strings"
)

// Name is the extension token.
const Name = "permessage-deflate"

// Params are the negotiated parameters of a session.
type Params struct {
	// ClientNoContextTakeover: the client resets its compressor after every
	// message, because the server demands it.
	ClientNoContextTakeover bool

	// ServerNoContextTakeover: the server resets its compressor after every
	// message, so the client need not keep the decompression window.
	ServerNoContextTakeover bool
}

// ErrNegotiation reports an invalid or unexpected Sec-WebSocket-Extensions
// response. The handshake must fail.
var ErrNegotiation = errors.New("deflate: invalid extension negotiation response")

// Offer is the Sec-WebSocket-Extensions request value. It is the widest
// offer: context takeover in both directions and the full window, which
// gives the best compression and the fastest compressor. The server
// decides the rest (RFC 7692 §7.1): it may decline the extension, demand
// client_no_context_takeover, reset its own context or shrink its window.
// The client never offers client_max_window_bits: compress/flate cannot
// limit its window below 15 bits.
const Offer = Name

// Negotiate checks the Sec-WebSocket-Extensions values of the server's
// response to Offer. It returns ok == false if the server did not enable
// any extension. Any extension other than permessage-deflate, more than one
// element, or a parameter the client did not allow is an error.
func Negotiate(values []string) (p Params, ok bool, err error) {
	exts, err := parseExtensions(values)
	if err != nil {
		return Params{}, false, err
	}
	switch {
	case len(exts) == 0:
		return Params{}, false, nil
	case len(exts) > 1:
		return Params{}, false, fmt.Errorf("%w: %d extensions accepted, want 1", ErrNegotiation, len(exts))
	case !strings.EqualFold(exts[0].name, Name):
		return Params{}, false, fmt.Errorf("%w: extension %q was not offered", ErrNegotiation, exts[0].name)
	}

	seen := map[string]bool{}
	for _, prm := range exts[0].params {
		name := strings.ToLower(prm.name)
		if seen[name] {
			return Params{}, false, fmt.Errorf("%w: duplicate parameter %q", ErrNegotiation, prm.name)
		}
		seen[name] = true
		switch name {
		case "server_no_context_takeover":
			p.ServerNoContextTakeover = true
		case "client_no_context_takeover":
			p.ClientNoContextTakeover = true
		case "server_max_window_bits":
			// The server may use a smaller window; the decompressor handles
			// any window up to 15 bits.
			if !prm.hasValue || !windowBits(prm.value) {
				return Params{}, false, fmt.Errorf("%w: invalid server_max_window_bits %q", ErrNegotiation, prm.value)
			}
			continue
		default:
			// client_max_window_bits is never offered, so it is rejected too
			// (RFC 7692 §7.1.2.2).
			return Params{}, false, fmt.Errorf("%w: unexpected parameter %q", ErrNegotiation, prm.name)
		}
		if prm.hasValue {
			return Params{}, false, fmt.Errorf("%w: parameter %q must not have a value", ErrNegotiation, prm.name)
		}
	}
	return p, true, nil
}

// windowBits reports whether v is a decimal integer from 8 to 15 without
// leading zeros (RFC 7692 §7.1.2.1).
func windowBits(v string) bool {
	switch v {
	case "8", "9", "10", "11", "12", "13", "14", "15":
		return true
	}
	return false
}

type extension struct {
	name   string
	params []param
}

type param struct {
	name     string
	value    string
	hasValue bool
}

// parseExtensions parses Sec-WebSocket-Extensions values (RFC 6455 §9.1):
//
//	extension-list = 1#extension
//	extension      = token *( OWS ";" OWS param )
//	param          = token [ OWS "=" OWS ( token / quoted-string ) ]
//
// Empty list elements are skipped, as RFC 9110 §5.6.1 allows. A quoted value
// must be a token once unquoted (RFC 7692 §7.1).
func parseExtensions(values []string) ([]extension, error) {
	var exts []extension
	for _, s := range values {
		p := parser{s: s}
		for {
			p.ows()
			if p.done() {
				break
			}
			if p.eat(',') {
				continue
			}
			name := p.token()
			if name == "" {
				return nil, p.fail("extension name")
			}
			ext := extension{name: name}
			for {
				p.ows()
				if p.done() || p.eat(',') {
					break
				}
				if !p.eat(';') {
					return nil, p.fail("';' or ','")
				}
				p.ows()
				prm := param{name: p.token()}
				if prm.name == "" {
					return nil, p.fail("parameter name")
				}
				p.ows()
				if p.eat('=') {
					p.ows()
					prm.hasValue = true
					if p.peek('"') {
						v, ok := p.quoted()
						if !ok || !isToken(v) {
							return nil, p.fail("quoted token value")
						}
						prm.value = v
					} else if prm.value = p.token(); prm.value == "" {
						return nil, p.fail("parameter value")
					}
				}
				ext.params = append(ext.params, prm)
			}
			exts = append(exts, ext)
		}
	}
	return exts, nil
}

type parser struct {
	s string
	i int
}

func (p *parser) done() bool { return p.i >= len(p.s) }

func (p *parser) peek(c byte) bool { return p.i < len(p.s) && p.s[p.i] == c }

func (p *parser) eat(c byte) bool {
	if p.peek(c) {
		p.i++
		return true
	}
	return false
}

func (p *parser) ows() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *parser) token() string {
	start := p.i
	for p.i < len(p.s) && isTokenChar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i]
}

// quoted parses a quoted-string and returns its unescaped content.
func (p *parser) quoted() (string, bool) {
	p.i++ // opening quote
	var b strings.Builder
	for p.i < len(p.s) {
		c := p.s[p.i]
		p.i++
		switch {
		case c == '"':
			return b.String(), true
		case c == '\\':
			if p.i == len(p.s) {
				return "", false
			}
			b.WriteByte(p.s[p.i])
			p.i++
		case c == '\t' || (c >= 0x20 && c != 0x7F):
			b.WriteByte(c)
		default:
			return "", false
		}
	}
	return "", false
}

func (p *parser) fail(want string) error {
	return fmt.Errorf("%w: malformed Sec-WebSocket-Extensions %q: want %s at offset %d", ErrNegotiation, p.s, want, p.i)
}

// isTokenChar reports whether c is a tchar (RFC 9110 §5.6.2).
func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTokenChar(s[i]) {
			return false
		}
	}
	return true
}
