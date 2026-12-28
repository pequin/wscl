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

package deflate

import (
	"errors"
	"reflect"
	"testing"
)

func TestOffer(t *testing.T) {
	exts, err := parseExtensions([]string{Offer})
	if err != nil || len(exts) != 1 || exts[0].name != Name || len(exts[0].params) != 0 {
		t.Fatalf("Offer %q parses as %+v, %v", Offer, exts, err)
	}
}

func TestNegotiate(t *testing.T) {
	ok := func(c, s bool) Params { return Params{ClientNoContextTakeover: c, ServerNoContextTakeover: s} }
	tests := []struct {
		name   string
		values []string
		want   Params
		ok     bool
	}{
		{"absent", nil, Params{}, false},
		{"empty value", []string{""}, Params{}, false},
		{"only commas", []string{" , ,"}, Params{}, false},

		{"plain", []string{"permessage-deflate"}, ok(false, false), true},
		{"both", []string{"permessage-deflate; client_no_context_takeover; server_no_context_takeover"}, ok(true, true), true},
		{"server demands client reset", []string{"permessage-deflate; client_no_context_takeover"}, ok(true, false), true},
		{"server resets itself unasked", []string{"permessage-deflate;server_no_context_takeover"}, ok(false, true), true},
		{"case and spaces", []string{"  Permessage-Deflate ;\tServer_No_Context_Takeover  "}, ok(false, true), true},
		{"window bits", []string{"permessage-deflate; server_max_window_bits=10"}, ok(false, false), true},
		{"window bits quoted", []string{`permessage-deflate; server_max_window_bits="15"`}, ok(false, false), true},
		{"window bits spaced", []string{"permessage-deflate; server_max_window_bits = 8"}, ok(false, false), true},
		{"trailing comma", []string{"permessage-deflate,"}, ok(false, false), true},
		{"split across values", []string{"", "permessage-deflate"}, ok(false, false), true},
	}
	for _, tt := range tests {
		got, gotOK, err := Negotiate(tt.values)
		if err != nil || gotOK != tt.ok || got != tt.want {
			t.Errorf("%s: Negotiate = %+v, %v, %v; want %+v, %v", tt.name, got, gotOK, err, tt.want, tt.ok)
		}
	}
}

func TestNegotiateErrors(t *testing.T) {
	tests := []struct {
		name   string
		values []string
	}{
		{"foreign extension", []string{"x-webkit-deflate-frame"}},
		{"two elements", []string{"permessage-deflate, permessage-deflate"}},
		{"two values", []string{"permessage-deflate", "permessage-deflate"}},
		{"foreign plus ours", []string{"permessage-deflate, foo"}},
		{"unknown parameter", []string{"permessage-deflate; foo"}},
		{"client_max_window_bits not offered", []string{"permessage-deflate; client_max_window_bits=10"}},
		{"duplicate parameter", []string{"permessage-deflate; server_no_context_takeover; server_no_context_takeover"}},
		{"duplicate in other case", []string{"permessage-deflate; server_no_context_takeover; SERVER_NO_CONTEXT_TAKEOVER"}},
		{"value on flag", []string{"permessage-deflate; server_no_context_takeover=1"}},
		{"window bits without value", []string{"permessage-deflate; server_max_window_bits"}},
		{"window bits 7", []string{"permessage-deflate; server_max_window_bits=7"}},
		{"window bits 16", []string{"permessage-deflate; server_max_window_bits=16"}},
		{"window bits leading zero", []string{"permessage-deflate; server_max_window_bits=09"}},
		{"window bits text", []string{"permessage-deflate; server_max_window_bits=abc"}},
		{"missing name", []string{"; server_no_context_takeover"}},
		{"missing parameter name", []string{"permessage-deflate; =1"}},
		{"missing value", []string{"permessage-deflate; server_max_window_bits="}},
		{"junk after name", []string{"permessage-deflate x"}},
		{"unterminated quote", []string{`permessage-deflate; server_max_window_bits="10`}},
		{"quoted empty", []string{`permessage-deflate; server_max_window_bits=""`}},
		{"quoted non-token", []string{`permessage-deflate; server_max_window_bits="1 0"`}},
		{"control char in quote", []string{"permessage-deflate; server_max_window_bits=\"1\x010\""}},
		{"dangling escape", []string{`permessage-deflate; server_max_window_bits="10\`}},
	}
	for _, tt := range tests {
		if p, ok, err := Negotiate(tt.values); !errors.Is(err, ErrNegotiation) || ok || p != (Params{}) {
			t.Errorf("%s: Negotiate = %+v, %v, %v; want ErrNegotiation", tt.name, p, ok, err)
		}
	}
}

func TestParseExtensions(t *testing.T) {
	got, err := parseExtensions([]string{`a; x; y=1, b;z="1\5"`, "c"})
	if err != nil {
		t.Fatal(err)
	}
	want := []extension{
		{name: "a", params: []param{{name: "x"}, {name: "y", value: "1", hasValue: true}}},
		{name: "b", params: []param{{name: "z", value: "15", hasValue: true}}},
		{name: "c"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseExtensions = %+v, want %+v", got, want)
	}
}

func FuzzExtensions(f *testing.F) {
	f.Add("permessage-deflate; client_no_context_takeover; server_max_window_bits=10")
	f.Add(`permessage-deflate; server_max_window_bits="15", foo`)
	f.Add(" , ;=\"\\")
	f.Fuzz(func(t *testing.T, s string) {
		a, errA := parseExtensions([]string{s})
		b, errB := parseExtensions([]string{s})
		if (errA == nil) != (errB == nil) || !reflect.DeepEqual(a, b) {
			t.Fatal("parser is not deterministic")
		}
		p, ok, err := Negotiate([]string{s})
		if err != nil && (ok || p != (Params{})) {
			t.Fatalf("error %v with a result", err)
		}
	})
}
