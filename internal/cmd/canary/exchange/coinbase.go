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

// Coinbase is the Coinbase Exchange feed: BTC-USD matches and heartbeats,
// optionally level2_batch. Trade ids of a product grow by one, and the
// heartbeat repeats the last trade id once a second, so a lost match is
// visible even between trades.
type Coinbase struct {
	Level2 bool
}

func (Coinbase) Name() string { return "coinbase" }
func (Coinbase) URL() string  { return "wss://ws-feed.exchange.coinbase.com" }

func (c Coinbase) Subscribe() [][]byte {
	channels := []string{"matches", "heartbeat"}
	if c.Level2 {
		channels = append(channels, "level2_batch")
	}
	msg, _ := json.Marshal(map[string]any{
		"type":        "subscribe",
		"product_ids": []string{"BTC-USD"},
		"channels":    channels,
	})
	return [][]byte{msg}
}

func (Coinbase) Silence() time.Duration { return 10 * time.Second }
func (Coinbase) Ping(int) []byte        { return nil }
func (Coinbase) NewChecker() Checker    { return &coinbaseChecker{} }

type coinbaseChecker struct {
	lastTrade int64 // 0 before the first match
	lastSeq   int64 // sequence of the previous message of the product
}

func (c *coinbaseChecker) Check(msg []byte) Result {
	var m struct {
		Type        string `json:"type"`
		TradeID     int64  `json:"trade_id"`
		LastTradeID int64  `json:"last_trade_id"`
		Sequence    int64  `json:"sequence"`
		Message     string `json:"message"`
		Reason      string `json:"reason"`
	}
	if err := json.Unmarshal(msg, &m); err != nil {
		return Result{Kind: "invalid", Problems: problem("invalid JSON: %v", err)}
	}
	r := Result{Kind: m.Type}
	switch m.Type {
	case "last_match", "match":
		if m.Type == "match" && c.lastTrade != 0 && m.TradeID != c.lastTrade+1 {
			r.Problems = problem("trade id %d after %d", m.TradeID, c.lastTrade)
		}
		c.lastTrade = m.TradeID
		r.Problems = append(r.Problems, c.sequence(m.Sequence)...)
		r.Kind = "trade"
	case "heartbeat":
		if c.lastTrade != 0 && m.LastTradeID > c.lastTrade {
			r.Problems = problem("heartbeat last trade %d, but the last match was %d", m.LastTradeID, c.lastTrade)
			c.lastTrade = m.LastTradeID
		}
		r.Problems = append(r.Problems, c.sequence(m.Sequence)...)
	case "error":
		r.Problems = problem("error: %s %s", m.Message, m.Reason)
	case "l2update", "snapshot":
		r.Kind = "depth"
	}
	return r
}

// sequence checks that the product sequence never goes back. It is not
// contiguous across channels, so only order is checked.
func (c *coinbaseChecker) sequence(seq int64) []string {
	if seq == 0 {
		return nil
	}
	var p []string
	if c.lastSeq != 0 && seq < c.lastSeq {
		p = problem("sequence %d after %d", seq, c.lastSeq)
	}
	c.lastSeq = max(c.lastSeq, seq)
	return p
}
