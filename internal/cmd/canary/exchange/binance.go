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

package exchange

import (
	"encoding/json"
	"time"
)

// Binance is Binance Spot: BTCUSDT trades and, with Books, the diff depth
// stream. The server pings every 20 s and closes a connection without a
// Pong within a minute, and it closes every connection after 24 h.
type Binance struct {
	Books bool
}

func (Binance) Name() string { return "binance" }

func (b Binance) URL() string {
	if b.Books {
		return "wss://stream.binance.com:9443/stream?streams=btcusdt@trade/btcusdt@depth@100ms"
	}
	return "wss://stream.binance.com:9443/stream?streams=btcusdt@trade"
}

func (Binance) Subscribe() [][]byte    { return nil } // the streams are in the URL
func (Binance) Silence() time.Duration { return 60 * time.Second }
func (Binance) Ping(int) []byte        { return nil } // protocol pings only
func (Binance) NewChecker() Checker    { return &binanceChecker{} }

type binanceChecker struct {
	lastTrade int64 // t of the previous trade; 0 before the first
	lastU     int64 // u of the previous depth event; 0 before the first
}

// Check verifies that trade ids grow by one and that every depth event
// starts right after the previous one: U == previous u + 1.
func (c *binanceChecker) Check(msg []byte) Result {
	var m struct {
		Stream string `json:"stream"`
		Data   struct {
			E  string `json:"e"`
			T  int64  `json:"t"`
			U1 int64  `json:"U"`
			U2 int64  `json:"u"`
			// encoding/json matches keys case-insensitively when no field
			// has the exact name: without these, the event time "E" would
			// land in "e" and the trade time "T" in "t".
			EventTime json.RawMessage `json:"E"`
			TradeTime json.RawMessage `json:"T"`
		} `json:"data"`
	}
	if err := json.Unmarshal(msg, &m); err != nil {
		return Result{Kind: "invalid", Problems: problem("invalid JSON: %v", err)}
	}
	switch m.Data.E {
	case "trade":
		r := Result{Kind: "trade"}
		if c.lastTrade != 0 && m.Data.T != c.lastTrade+1 {
			r.Problems = problem("trade id %d after %d", m.Data.T, c.lastTrade)
		}
		c.lastTrade = m.Data.T
		return r
	case "depthUpdate":
		r := Result{Kind: "depth"}
		if c.lastU != 0 && m.Data.U1 != c.lastU+1 {
			r.Problems = problem("depth U %d after u %d", m.Data.U1, c.lastU)
		}
		c.lastU = m.Data.U2
		return r
	}
	return Result{Kind: "other"}
}
