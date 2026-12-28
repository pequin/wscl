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

// Package exchange describes the exchanges of the canary (testing §11):
// where to connect, what to subscribe to, the user-level heartbeat, and how
// to check the continuity of every stream within a session.
package exchange

import (
	"fmt"
	"time"
)

// Exchange is one exchange. A Checker is created for every session, so
// continuity is checked within a session only: data is not expected while
// the client reconnects.
type Exchange interface {
	Name() string
	URL() string
	Subscribe() [][]byte    // sent right after Connect
	Silence() time.Duration // longer without a message means a stuck session
	Ping(id int) []byte     // user-level ping, or nil if the exchange has none
	NewChecker() Checker
}

// Checker checks the messages of one session.
type Checker interface {
	// Check inspects a message. It returns problems: gaps, broken
	// checksums, invalid JSON. pong reports the answer to Ping with its id.
	Check(msg []byte) (r Result)
}

// Result is what Check found in one message.
type Result struct {
	Kind     string   // "trade", "depth", "heartbeat", "pong", "control", …
	Problems []string // continuity or integrity violations
	PongID   int      // the id of an answer to Ping, or 0
}

// problem formats one violation.
func problem(format string, args ...any) []string {
	return []string{fmt.Sprintf(format, args...)}
}

// ByName returns the exchanges with the given names.
func ByName(names []string, cfg Config) ([]Exchange, error) {
	var res []Exchange
	for _, n := range names {
		switch n {
		case "binance":
			res = append(res, Binance{Books: cfg.Books})
		case "coinbase":
			res = append(res, Coinbase{Level2: cfg.CoinbaseLevel2})
		case "kraken":
			res = append(res, Kraken{PricePrecision: cfg.KrakenPricePrecision, QtyPrecision: cfg.KrakenQtyPrecision, Books: cfg.Books})
		default:
			return nil, fmt.Errorf("unknown exchange %q", n)
		}
	}
	return res, nil
}

// Config holds the details that must be checked against the exchanges'
// documentation on the first smoke run.
type Config struct {
	Books                bool // order books besides trades (Binance depth, Kraken book)
	CoinbaseLevel2       bool // subscribe to level2_batch (may require authentication)
	KrakenPricePrecision int  // BTC/USD: 1
	KrakenQtyPrecision   int  // BTC/USD: 8
}
