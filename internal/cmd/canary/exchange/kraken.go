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
	"hash/crc32"
	"math/big"
	"slices"
	"strings"
	"time"
)

// Kraken is the Kraken v2 feed: BTC/USD trades and the book of depth 10.
// Every book message carries a CRC32 of the top levels, so the canary
// keeps the book and checks every update. Kraken also has a user-level
// ping.
type Kraken struct {
	PricePrecision, QtyPrecision int
	Books                        bool // also the book of depth 10
}

const krakenDepth = 10

func (Kraken) Name() string { return "kraken" }
func (Kraken) URL() string  { return "wss://ws.kraken.com/v2" }

func (k Kraken) Subscribe() [][]byte {
	trade, _ := json.Marshal(map[string]any{
		"method": "subscribe",
		"params": map[string]any{"channel": "trade", "symbol": []string{"BTC/USD"}},
	})
	book, _ := json.Marshal(map[string]any{
		"method": "subscribe",
		"params": map[string]any{"channel": "book", "symbol": []string{"BTC/USD"}, "depth": krakenDepth},
	})
	if !k.Books {
		return [][]byte{trade}
	}
	return [][]byte{trade, book}
}

func (Kraken) Silence() time.Duration { return 10 * time.Second }

func (Kraken) Ping(id int) []byte {
	msg, _ := json.Marshal(map[string]any{"method": "ping", "req_id": id})
	return msg
}

func (k Kraken) NewChecker() Checker {
	return &krakenChecker{prices: k.PricePrecision, qtys: k.QtyPrecision}
}

type krakenChecker struct {
	prices, qtys int
	bids, asks   map[string]level // by canonical price
	haveBook     bool
	lastTrade    int64
}

// level is one price level as text with the instrument's precision.
type level struct {
	price, qty string
	value      float64 // price, for sorting
}

type krakenLevel struct {
	Price json.Number `json:"price"`
	Qty   json.Number `json:"qty"`
}

func (c *krakenChecker) Check(msg []byte) Result {
	var m struct {
		Channel string `json:"channel"`
		Type    string `json:"type"`
		Method  string `json:"method"`
		ReqID   int    `json:"req_id"`
		Success *bool  `json:"success"`
		Error   string `json:"error"`
		Data    []struct {
			TradeID  int64         `json:"trade_id"`
			Bids     []krakenLevel `json:"bids"`
			Asks     []krakenLevel `json:"asks"`
			Checksum uint32        `json:"checksum"`
		} `json:"data"`
	}
	d := json.NewDecoder(strings.NewReader(string(msg)))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		return Result{Kind: "invalid", Problems: problem("invalid JSON: %v", err)}
	}
	switch {
	case m.Method == "pong":
		return Result{Kind: "pong", PongID: m.ReqID}
	case m.Method != "":
		r := Result{Kind: "control"}
		if m.Success != nil && !*m.Success {
			r.Problems = problem("%s failed: %s", m.Method, m.Error)
		}
		return r
	case m.Channel == "heartbeat", m.Channel == "status":
		return Result{Kind: m.Channel}
	case m.Channel == "trade":
		r := Result{Kind: "trade"}
		for _, t := range m.Data {
			if m.Type == "update" && c.lastTrade != 0 && t.TradeID != c.lastTrade+1 {
				r.Problems = append(r.Problems, problem("trade id %d after %d", t.TradeID, c.lastTrade)...)
			}
			c.lastTrade = t.TradeID
		}
		return r
	case m.Channel == "book":
		r := Result{Kind: "depth"}
		for _, b := range m.Data {
			if m.Type == "snapshot" || !c.haveBook {
				if m.Type != "snapshot" {
					r.Problems = append(r.Problems, problem("book update before the snapshot")...)
				}
				c.bids, c.asks, c.haveBook = map[string]level{}, map[string]level{}, true
			}
			if err := c.apply(c.bids, b.Bids); err != nil {
				return Result{Kind: "invalid", Problems: problem("book: %v", err)}
			}
			if err := c.apply(c.asks, b.Asks); err != nil {
				return Result{Kind: "invalid", Problems: problem("book: %v", err)}
			}
			c.trim()
			if sum := c.checksum(); sum != b.Checksum {
				r.Problems = append(r.Problems, problem("book checksum %d, computed %d", b.Checksum, sum)...)
			}
		}
		return r
	}
	return Result{Kind: "other"}
}

// apply sets or deletes (qty 0) the levels of one side.
func (c *krakenChecker) apply(side map[string]level, levels []krakenLevel) error {
	for _, l := range levels {
		p, err := decimal(string(l.Price), c.prices)
		if err != nil {
			return err
		}
		q, err := decimal(string(l.Qty), c.qtys)
		if err != nil {
			return err
		}
		if strings.Trim(q, "0.") == "" {
			delete(side, p)
			continue
		}
		v, _ := new(big.Rat).SetString(p)
		f, _ := v.Float64()
		side[p] = level{price: p, qty: q, value: f}
	}
	return nil
}

// sorted returns the best levels of a side: bids high to low, asks low to
// high.
func sorted(side map[string]level, desc bool) []level {
	ls := make([]level, 0, len(side))
	for _, l := range side {
		ls = append(ls, l)
	}
	slices.SortFunc(ls, func(a, b level) int {
		if desc {
			a, b = b, a
		}
		switch {
		case a.value < b.value:
			return -1
		case a.value > b.value:
			return 1
		}
		return 0
	})
	return ls
}

// trim keeps the subscribed depth: levels beyond it leave the book.
func (c *krakenChecker) trim() {
	for _, side := range []struct {
		m    map[string]level
		desc bool
	}{{c.bids, true}, {c.asks, false}} {
		for _, l := range sorted(side.m, side.desc)[min(krakenDepth, len(side.m)):] {
			delete(side.m, l.price)
		}
	}
}

// checksum is CRC32 over the top ten asks (low to high), then the top ten
// bids (high to low); every level contributes its price and quantity
// without the decimal point and leading zeros.
func (c *krakenChecker) checksum() uint32 {
	var b strings.Builder
	for _, side := range []struct {
		m    map[string]level
		desc bool
	}{{c.asks, false}, {c.bids, true}} {
		ls := sorted(side.m, side.desc)
		for _, l := range ls[:min(10, len(ls))] {
			b.WriteString(digits(l.price))
			b.WriteString(digits(l.qty))
		}
	}
	return crc32.ChecksumIEEE([]byte(b.String()))
}

// decimal formats a JSON number with exactly prec fractional digits.
func decimal(s string, prec int) (string, error) {
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return "", &numberError{s}
	}
	return r.FloatString(prec), nil
}

type numberError struct{ s string }

func (e *numberError) Error() string { return "invalid number " + e.s }

// digits removes the decimal point and the leading zeros.
func digits(s string) string {
	s = strings.ReplaceAll(s, ".", "")
	s = strings.TrimLeft(s, "0")
	return s
}
