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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// handler serves one connection of a scripted server. req is the parsed
// request; br holds anything the client sent after it.
type handler func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request)

// testServer is a loopback server that runs a handler per connection and
// records every request.
type testServer struct {
	ln   net.Listener
	addr string // host:port
	mu   sync.Mutex
	reqs []*http.Request
	wg   sync.WaitGroup
}

func (s *testServer) requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.reqs...)
}

// serve starts a server; with cert != nil it speaks TLS.
func serve(t *testing.T, cert *tls.Certificate, h handler) *testServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cert != nil {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}})
	}
	s := &testServer{ln: ln, addr: ln.Addr().String()}
	s.wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				s.mu.Lock()
				s.reqs = append(s.reqs, req)
				s.mu.Unlock()
				h(t, conn, br, req)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		s.wg.Wait()
	})
	return s
}

// respond writes a raw response; "{ACCEPT}" is replaced with the correct
// Sec-WebSocket-Accept for req.
func respond(conn net.Conn, req *http.Request, raw string) {
	raw = strings.ReplaceAll(raw, "{ACCEPT}", acceptKey(req.Header.Get("Sec-WebSocket-Key")))
	_, _ = io.WriteString(conn, raw)
}

// switching returns a handler answering a valid 101 with extra header lines.
func switching(extra string) handler {
	return func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		respond(conn, req, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACCEPT}\r\n"+extra+"\r\n")
	}
}

// selfSigned returns a certificate for 127.0.0.1 and localhost and a pool
// that trusts it.
func selfSigned(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wscl test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// connectProxy is a test HTTP proxy that tunnels CONNECT requests and
// records the Proxy-Authorization it saw.
type connectProxy struct {
	*testServer
	auth chan string
}

func newConnectProxy(t *testing.T, cert *tls.Certificate) *connectProxy {
	p := &connectProxy{auth: make(chan string, 10)}
	p.testServer = serve(t, cert, func(t *testing.T, conn net.Conn, br *bufio.Reader, req *http.Request) {
		p.auth <- req.Header.Get("Proxy-Authorization")
		if req.Method != http.MethodConnect {
			_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		up, err := net.Dial("tcp", req.Host)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(up, br)
			close(done)
		}()
		_, _ = io.Copy(conn, up)
		conn.Close()
		<-done
	})
	return p
}
