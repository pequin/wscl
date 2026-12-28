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
	"fmt"
	"hash/crc32"
	"strings"
	"testing"
)

// feed runs messages through a checker and returns the number of problems
// per message.
func feed(c Checker, msgs ...string) []int {
	var res []int
	for _, m := range msgs {
		res = append(res, len(c.Check([]byte(m)).Problems))
	}
	return res
}

func TestBinance(t *testing.T) {
	trade := func(id int) string {
		// The real shape: "E" and "T" differ from "e" and "t" only in case.
		return fmt.Sprintf(`{"stream":"btcusdt@trade","data":{"e":"trade","E":1766349905761,"s":"BTCUSDT","t":%d,"p":"97000.01","q":"0.001","T":1766349905760,"m":true,"M":true}}`, id)
	}
	depth := func(u1, u2 int) string {
		return fmt.Sprintf(`{"stream":"btcusdt@depth@100ms","data":{"e":"depthUpdate","E":1766349905761,"s":"BTCUSDT","U":%d,"u":%d,"b":[["97000.00","0.5"]],"a":[]}}`, u1, u2)
	}
	got := feed(Binance{}.NewChecker(), trade(10), trade(11), trade(13), depth(100, 105), depth(106, 110), depth(112, 115), "{", `{"result":null,"id":1}`)
	want := []int{0, 0, 1, 0, 0, 1, 1, 0}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("problems %v, want %v", got, want)
	}
	var b Binance
	if b.URL() == "" || b.Subscribe() != nil || b.Ping(1) != nil || b.Silence() == 0 {
		t.Fatal("binance settings")
	}
	if strings.Contains(b.URL(), "depth") || !strings.Contains(Binance{Books: true}.URL(), "depth") {
		t.Fatalf("binance streams: %s", b.URL())
	}
}

func TestCoinbase(t *testing.T) {
	c := Coinbase{}.NewChecker()
	got := feed(c,
		`{"type":"subscriptions"}`,
		`{"type":"last_match","trade_id":5,"sequence":100}`,
		`{"type":"match","trade_id":6,"sequence":101}`,
		`{"type":"heartbeat","last_trade_id":6,"sequence":101}`,
		`{"type":"heartbeat","last_trade_id":8,"sequence":105}`, // matches 7 and 8 lost
		`{"type":"match","trade_id":9,"sequence":106}`,
		`{"type":"match","trade_id":11,"sequence":104}`, // gap and sequence back
		`{"type":"error","message":"Failed to subscribe","reason":"auth"}`,
		`not json`,
	)
	want := []int{0, 0, 0, 0, 1, 0, 2, 1, 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("problems %v, want %v", got, want)
	}
	var sub struct {
		Channels []string `json:"channels"`
	}
	_ = json.Unmarshal(Coinbase{Level2: true}.Subscribe()[0], &sub)
	if strings.Join(sub.Channels, ",") != "matches,heartbeat,level2_batch" {
		t.Fatalf("channels %v", sub.Channels)
	}
}

// krakenBook builds a book message with a correct or a given checksum.
func krakenBook(typ string, bids, asks [][2]string, sum *uint32) string {
	enc := func(ls [][2]string) string {
		var parts []string
		for _, l := range ls {
			parts = append(parts, fmt.Sprintf(`{"price":%s,"qty":%s}`, l[0], l[1]))
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	s := uint32(0)
	if sum != nil {
		s = *sum
	}
	return fmt.Sprintf(`{"channel":"book","type":%q,"data":[{"symbol":"BTC/USD","bids":%s,"asks":%s,"checksum":%d}]}`, typ, enc(bids), enc(asks), s)
}

func TestKrakenBook(t *testing.T) {
	k := Kraken{PricePrecision: 1, QtyPrecision: 8}
	c := k.NewChecker().(*krakenChecker)

	// The checksum of the documented algorithm, computed by hand: asks
	// low to high, then bids high to low; no point, no leading zeros.
	asks := [][2]string{{"45285.2", "0.00100000"}, {"45286.4", "1.54582015"}}
	bids := [][2]string{{"45283.5", "0.10000000"}, {"45283.4", "1.54582015"}}
	text := "452852" + "100000" + "452864" + "154582015" + "452835" + "10000000" + "452834" + "154582015"
	sum := crc32.ChecksumIEEE([]byte(text))
	if r := c.Check([]byte(krakenBook("snapshot", bids, asks, &sum))); len(r.Problems) != 0 {
		t.Fatalf("snapshot: %v", r.Problems)
	}

	// Remove an ask, change a bid; numbers may come without trailing zeros.
	text = "452864" + "154582015" + "452835" + "20000000" + "452834" + "154582015"
	sum = crc32.ChecksumIEEE([]byte(text))
	upd := krakenBook("update", [][2]string{{"45283.5", "0.2"}}, [][2]string{{"45285.2", "0"}}, &sum)
	if r := c.Check([]byte(upd)); len(r.Problems) != 0 {
		t.Fatalf("update: %v", r.Problems)
	}

	bad := uint32(1)
	if r := c.Check([]byte(krakenBook("update", nil, nil, &bad))); len(r.Problems) != 1 {
		t.Fatalf("wrong checksum not detected: %v", r.Problems)
	}
	if r := k.NewChecker().Check([]byte(krakenBook("update", nil, nil, nil))); len(r.Problems) == 0 {
		t.Fatal("update before snapshot not detected")
	}
	if r := c.Check([]byte(`{"channel":"book","type":"update","data":[{"bids":[{"price":"x","qty":1}]}]}`)); r.Kind != "invalid" {
		t.Fatalf("bad number: %+v", r)
	}
}

func TestKrakenDepthTrim(t *testing.T) {
	c := Kraken{PricePrecision: 1, QtyPrecision: 8}.NewChecker().(*krakenChecker)
	var bids [][2]string
	for i := range 12 {
		bids = append(bids, [2]string{fmt.Sprintf("%d.0", 100+i), "1"})
	}
	c.Check([]byte(krakenBook("snapshot", bids, nil, nil)))
	if len(c.bids) != krakenDepth {
		t.Fatalf("book keeps %d bids", len(c.bids))
	}
	if _, ok := c.bids["100.0"]; ok {
		t.Fatal("the worst bid was kept")
	}
}

func TestKrakenOther(t *testing.T) {
	k := Kraken{PricePrecision: 1, QtyPrecision: 8}
	c := k.NewChecker()
	got := feed(c,
		`{"channel":"status","type":"update","data":[]}`,
		`{"method":"subscribe","success":true}`,
		`{"method":"subscribe","success":false,"error":"bad symbol"}`,
		`{"channel":"heartbeat"}`,
		`{"channel":"trade","type":"snapshot","data":[{"trade_id":7},{"trade_id":9}]}`,
		`{"channel":"trade","type":"update","data":[{"trade_id":10}]}`,
		`{"channel":"trade","type":"update","data":[{"trade_id":12}]}`,
		`{"channel":"x"}`,
		`[`,
	)
	want := []int{0, 0, 1, 0, 0, 0, 1, 0, 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("problems %v, want %v", got, want)
	}
	if r := c.Check([]byte(`{"method":"pong","req_id":42}`)); r.Kind != "pong" || r.PongID != 42 {
		t.Fatalf("pong: %+v", r)
	}
	var ping struct {
		Method string `json:"method"`
		ReqID  int    `json:"req_id"`
	}
	_ = json.Unmarshal(k.Ping(5), &ping)
	if ping.Method != "ping" || ping.ReqID != 5 {
		t.Fatal("kraken settings")
	}
	// Trades only by default; the book with Books.
	if n, m := len(k.Subscribe()), len(Kraken{Books: true}.Subscribe()); n != 1 || m != 2 {
		t.Fatalf("kraken subscriptions: %d and %d with books", n, m)
	}
}

func TestByName(t *testing.T) {
	ex, err := ByName([]string{"binance", "coinbase", "kraken"}, Config{})
	if err != nil || len(ex) != 3 || ex[2].Name() != "kraken" {
		t.Fatalf("ByName = %v, %v", ex, err)
	}
	if _, err := ByName([]string{"nyse"}, Config{}); err == nil {
		t.Fatal("unknown exchange accepted")
	}
}
