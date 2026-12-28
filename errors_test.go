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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
)

func TestSentinelErrorsAreDistinct(t *testing.T) {
	all := []error{
		ErrNotConnected, ErrAlreadyConnected, ErrAborted, ErrClosed, ErrConnectionLost,
		ErrProtocol, ErrInvalidUTF8, ErrTimeout, ErrSendQueueFull,
	}
	seen := map[string]bool{}
	for i, a := range all {
		if seen[a.Error()] {
			t.Errorf("duplicate message %q", a.Error())
		}
		seen[a.Error()] = true
		for j, b := range all {
			if (i == j) != errors.Is(a, b) {
				t.Errorf("errors.Is(%v, %v) = %v", a, b, i != j)
			}
		}
	}
}

func TestErrTimeout(t *testing.T) {
	if !errors.Is(ErrTimeout, os.ErrDeadlineExceeded) {
		t.Error("errors.Is(ErrTimeout, os.ErrDeadlineExceeded) = false")
	}
	wrapped := fmt.Errorf("connect: %w", ErrTimeout)
	if !errors.Is(wrapped, ErrTimeout) || !errors.Is(wrapped, os.ErrDeadlineExceeded) {
		t.Error("wrapped ErrTimeout lost its identity")
	}
	var ne net.Error
	if !errors.As(wrapped, &ne) || !ne.Timeout() || !ne.Temporary() { //nolint:staticcheck // Temporary is part of net.Error
		t.Error("ErrTimeout does not behave as a net.Error timeout")
	}
	if errors.Is(os.ErrDeadlineExceeded, ErrTimeout) {
		t.Error("os.ErrDeadlineExceeded must not match ErrTimeout")
	}
	if got := ErrTimeout.Error(); got != "wscl: timeout" {
		t.Errorf("Error() = %q", got)
	}
}

func TestErrConnectionLostWrapsCause(t *testing.T) {
	err := fmt.Errorf("%w: %w", ErrConnectionLost, io.ErrUnexpectedEOF)
	if !errors.Is(err, ErrConnectionLost) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cause not reachable from %v", err)
	}
}

func TestHandshakeError(t *testing.T) {
	detail := errors.New("bad Sec-WebSocket-Accept")
	tests := []struct {
		err  *HandshakeError
		want string
	}{
		{&HandshakeError{}, "wscl: handshake failed"},
		{&HandshakeError{StatusCode: 401}, "wscl: handshake failed: HTTP 401 Unauthorized"},
		{&HandshakeError{StatusCode: 599}, "wscl: handshake failed: HTTP 599"},
		{&HandshakeError{StatusCode: 101, Err: detail}, "wscl: handshake failed: HTTP 101 Switching Protocols: bad Sec-WebSocket-Accept"},
		{&HandshakeError{Err: detail}, "wscl: handshake failed: bad Sec-WebSocket-Accept"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
	}

	var err error = fmt.Errorf("connect: %w", &HandshakeError{StatusCode: 429, Header: http.Header{"Retry-After": {"5"}}, Err: detail})
	var he *HandshakeError
	if !errors.As(err, &he) || he.StatusCode != 429 || he.Header.Get("Retry-After") != "5" {
		t.Fatalf("errors.As failed for %v", err)
	}
	if !errors.Is(err, detail) {
		t.Error("Unwrap does not expose the detail error")
	}
	if (&HandshakeError{}).Unwrap() != nil {
		t.Error("Unwrap of empty HandshakeError must be nil")
	}
}

func TestCloseError(t *testing.T) {
	tests := []struct {
		err  *CloseError
		want string
	}{
		{&CloseError{Code: CloseNormal}, "wscl: closed by server: 1000 (normal closure)"},
		{&CloseError{Code: CloseNoStatus}, "wscl: closed by server: 1005 (no status)"},
		{&CloseError{Code: 4001, Reason: "bye \"now\""}, `wscl: closed by server: 4001 "bye \"now\""`},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
	}
	var ce *CloseError
	if err := fmt.Errorf("x: %w", &CloseError{Code: CloseGoingAway, Reason: "restart"}); !errors.As(err, &ce) || ce.Code != CloseGoingAway || ce.Reason != "restart" {
		t.Errorf("errors.As failed for %v", err)
	}
}

func TestCloseCodeString(t *testing.T) {
	tests := map[CloseCode]string{
		CloseNormal:             "1000 (normal closure)",
		CloseGoingAway:          "1001 (going away)",
		CloseProtocolError:      "1002 (protocol error)",
		CloseUnsupportedData:    "1003 (unsupported data)",
		1004:                    "1004",
		CloseNoStatus:           "1005 (no status)",
		CloseAbnormal:           "1006 (abnormal closure)",
		CloseInvalidPayload:     "1007 (invalid payload data)",
		ClosePolicyViolation:    "1008 (policy violation)",
		CloseMessageTooBig:      "1009 (message too big)",
		CloseMandatoryExtension: "1010 (mandatory extension)",
		CloseInternalError:      "1011 (internal error)",
		CloseServiceRestart:     "1012 (service restart)",
		CloseTryAgainLater:      "1013 (try again later)",
		CloseBadGateway:         "1014 (bad gateway)",
		CloseTLSHandshake:       "1015 (TLS handshake)",
		0:                       "0",
		4001:                    "4001",
	}
	for code, want := range tests {
		if got := code.String(); got != want {
			t.Errorf("CloseCode(%d).String() = %q, want %q", uint16(code), got, want)
		}
	}
}
