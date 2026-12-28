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

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// exchange is one public WebSocket endpoint and how to talk to it.
type exchange struct {
	name string
	url  string
	// lookup asks the exchange for the URL when it is not constant.
	lookup func() (string, error)
	// sub is the subscription; text unless binary is set.
	sub    string
	binary bool
	// want is a part of a message that carries market data, after the
	// exchange's own compression is removed.
	want string
	// ping and pong are the exchange's own heartbeat, if it has one: the
	// message to send and a part of the answer.
	ping, pong string
	// chain finds the numbers that link market data messages, if the
	// exchange has them: every message must begin where the one before it
	// ended, so a lost message shows.
	chain numbers
	// limit is the longest message that the exchange accepts, if it is
	// shorter than what the client compresses by itself.
	limit int
	// answer returns the reply to a heartbeat that the exchange sends and
	// waits an answer to, or "".
	answer func(msg []byte) string
}

// numbers describes the numbers in a message: last is the number it ends with.
// It continues either the number prev, or first-1. With last alone the
// numbers grow by one. Each is a regular expression with one group.
type numbers struct {
	last, prev, first string
	all               bool // every message has a number, not only market data
}

// number makes an expression for a field with an integer, quoted or not.
func number(field string) string { return `"` + field + `":\s*"?(-?\d+)` }

// exchanges are the public market data endpoints. They need no account.
var exchanges = []exchange{
	{name: "binance-spot", url: "wss://stream.binance.com:9443/ws",
		sub: `{"method":"SUBSCRIBE","params":["btcusdt@trade"],"id":1}`, want: `"e":"trade"`, chain: numbers{last: number("t")}},
	{name: "binance-linear", url: "wss://fstream.binance.com/market/ws",
		sub: `{"method":"SUBSCRIBE","params":["btcusdt@aggTrade"],"id":1}`, want: `"e":"aggTrade"`, chain: numbers{last: number("a")}},
	{name: "coinbase", url: "wss://ws-feed.exchange.coinbase.com",
		sub: `{"type":"subscribe","product_ids":["BTC-USD"],"channels":["matches","heartbeat"]}`, want: `"type":"match"`},
	{name: "coinbase-advanced", url: "wss://advanced-trade-ws.coinbase.com",
		sub: `{"type":"subscribe","product_ids":["BTC-USD"],"channel":"level2"}`, want: `"channel":"l2_data"`, chain: numbers{last: number("sequence_num"), all: true}},
	{name: "kraken", url: "wss://ws.kraken.com/v2",
		sub: `{"method":"subscribe","params":{"channel":"book","symbol":["BTC/USD"],"depth":10}}`, want: `"channel":"book"`,
		ping: `{"method":"ping","req_id":7}`, pong: `"method":"pong"`},
	{name: "kraken-futures", url: "wss://futures.kraken.com/ws/v1",
		sub: `{"event":"subscribe","feed":"book","product_ids":["PF_XBTUSD"]}`, want: `"feed":"book"`, chain: numbers{last: number("seq")}},
	{name: "okx", url: "wss://ws.okx.com:8443/ws/v5/public",
		sub: `{"op":"subscribe","args":[{"channel":"books","instId":"BTC-USDT"}]}`, want: `"action":"update"`, chain: numbers{last: number("seqId"), prev: number("prevSeqId")},
		ping: `ping`, pong: `pong`},
	{name: "bybit-spot", url: "wss://stream.bybit.com/v5/public/spot",
		sub: `{"op":"subscribe","args":["orderbook.50.BTCUSDT"]}`, want: `"topic":"orderbook`, chain: numbers{last: number("u")},
		ping: `{"op":"ping"}`, pong: `"pong"`},
	{name: "bybit-linear", url: "wss://stream.bybit.com/v5/public/linear",
		sub: `{"op":"subscribe","args":["orderbook.50.BTCUSDT"]}`, want: `"topic":"orderbook`, chain: numbers{last: number("u")},
		ping: `{"op":"ping"}`, pong: `pong`},
	{name: "bitget", url: "wss://ws.bitget.com/v2/ws/public",
		sub: `{"op":"subscribe","args":[{"instType":"SPOT","channel":"books","instId":"BTCUSDT"}]}`, want: `"action":"update"`,
		ping: `ping`, pong: `pong`},
	{name: "kucoin", lookup: kucoin,
		sub: `{"id":1,"type":"subscribe","topic":"/market/match:BTC-USDT","response":true}`, want: `"subject":"trade.l3match"`,
		ping: `{"id":2,"type":"ping"}`, pong: `"type":"pong"`},
	{name: "htx", url: "wss://api.huobi.pro/ws",
		sub: `{"sub":"market.btcusdt.depth.step0","id":"1"}`, want: `"tick"`, answer: htx},
	{name: "gate", url: "wss://api.gateio.ws/ws/v4/",
		sub: `{"time":1,"channel":"spot.order_book_update","event":"subscribe","payload":["BTC_USDT","100ms"]}`, want: `"event":"update"`, chain: numbers{last: number("u"), first: number("U")},
		ping: `{"time":1,"channel":"spot.ping"}`, pong: `spot.pong`},
	{name: "gate-futures", url: "wss://fx-ws.gateio.ws/v4/ws/usdt",
		sub: `{"time":1,"channel":"futures.order_book_update","event":"subscribe","payload":["BTC_USDT","100ms"]}`, want: `"event":"update"`, chain: numbers{last: number("u"), first: number("U")},
		ping: `{"time":1,"channel":"futures.ping"}`, pong: `futures.pong`},
	{name: "mexc", url: "wss://wbs-api.mexc.com/ws",
		sub: `{"method":"SUBSCRIPTION","params":["spot@public.aggre.depth.v3.api.pb@100ms@BTCUSDT"]}`, want: `spot@public.aggre.depth.v3.api.pb@100ms@BTCUSDT` + "\x1a",
		ping: `{"method":"PING"}`, pong: `PONG`},
	{name: "mexc-futures", url: "wss://contract.mexc.com/edge",
		sub: `{"method":"sub.depth","param":{"symbol":"BTC_USDT","compress":false}}`, want: `"push.depth"`, chain: numbers{last: number("version")},
		ping: `{"method":"ping"}`, pong: `pong`},
	{name: "bingx", url: "wss://open-api-ws.bingx.com/market",
		sub: `{"id":"1","reqType":"sub","dataType":"BTC-USDT@trade"}`, want: `"e":"trade"`, answer: bingx},
	{name: "bitfinex", url: "wss://api-pub.bitfinex.com/ws/2",
		sub: `{"event":"subscribe","channel":"book","symbol":"tBTCUSD"}`, want: `,[`,
		ping: `{"event":"ping","cid":7}`, pong: `"event":"pong"`},
	{name: "bitstamp", limit: 512, url: "wss://ws.bitstamp.net",
		sub: `{"event":"bts:subscribe","data":{"channel":"diff_order_book_btcusd"}}`, want: `"event":"data"`,
		ping: `{"event":"bts:heartbeat"}`, pong: `bts:heartbeat`},
	{name: "gemini", url: "wss://api.gemini.com/v2/marketdata",
		sub: `{"type":"subscribe","subscriptions":[{"name":"l2","symbols":["BTCUSD"]}]}`, want: `"type":"l2_updates"`},
	{name: "deribit", url: "wss://www.deribit.com/ws/api/v2",
		sub: `{"jsonrpc":"2.0","id":1,"method":"public/subscribe","params":{"channels":["book.BTC-PERPETUAL.100ms"]}}`, want: `"params":{`, chain: numbers{last: number("change_id"), prev: number("prev_change_id")},
		ping: `{"jsonrpc":"2.0","id":7,"method":"public/test","params":{}}`, pong: `"version"`},
	{name: "crypto.com", url: "wss://stream.crypto.com/exchange/v1/market",
		sub: `{"id":1,"method":"subscribe","params":{"channels":["book.BTC_USDT.10"]}}`, want: `"channel":"book"`, answer: cryptocom},
	{name: "hyperliquid", url: "wss://api.hyperliquid.xyz/ws",
		sub: `{"method":"subscribe","subscription":{"type":"l2Book","coin":"BTC"}}`, want: `"channel":"l2Book"`,
		ping: `{"method":"ping"}`, pong: `"channel":"pong"`},
	{name: "dydx", url: "wss://indexer.dydx.trade/v4/ws",
		sub: `{"type":"subscribe","channel":"v4_orderbook","id":"BTC-USD"}`, want: `"type":"channel_data"`},
	{name: "upbit", url: "wss://api.upbit.com/websocket/v1",
		sub: `[{"ticket":"wscl"},{"type":"orderbook","codes":["KRW-BTC"]}]`, want: `"type":"orderbook"`,
		ping: `PING`, pong: `UP`},
	{name: "bithumb", url: "wss://ws-api.bithumb.com/websocket/v1",
		sub: `[{"ticket":"wscl"},{"type":"orderbook","codes":["KRW-BTC"]}]`, want: `"type":"orderbook"`,
		ping: `PING`, pong: `UP`},
	{name: "bitmart", url: "wss://ws-manager-compress.bitmart.com/api?protocol=1.1",
		sub: `{"op":"subscribe","args":["spot/depth5:BTC_USDT"]}`, want: `"table":"spot/depth5"`,
		ping: `ping`, pong: `pong`},
	{name: "coinex", url: "wss://socket.coinex.com/v2/spot",
		sub: `{"method":"state.subscribe","params":{"market_list":["BTCUSDT"]},"id":1}`, want: `"state.update"`,
		ping: `{"method":"server.ping","params":{},"id":7}`, pong: `pong`},
	{name: "whitebit", url: "wss://api.whitebit.com/ws",
		sub: `{"id":1,"method":"depth_subscribe","params":["BTC_USDT",10,"0",true]}`, want: `"depth_update"`,
		ping: `{"id":7,"method":"ping","params":[]}`, pong: `pong`},
	{name: "phemex", url: "wss://ws.phemex.com",
		sub: `{"id":1,"method":"orderbook.subscribe","params":["sBTCUSDT"]}`, want: `"book"`,
		ping: `{"id":7,"method":"server.ping","params":[]}`, pong: `pong`},
	{name: "bitflyer", url: "wss://ws.lightstream.bitflyer.com/json-rpc",
		sub: `{"jsonrpc":"2.0","method":"subscribe","params":{"channel":"lightning_board_BTC_JPY"}}`, want: `channelMessage`},
	{name: "poloniex", url: "wss://ws.poloniex.com/ws/public",
		sub: `{"event":"subscribe","channel":["book_lv2"],"symbols":["btc_usdt"]}`, want: `"action":"update"`, chain: numbers{last: number("id"), prev: number("lastId")},
		ping: `{"event":"ping"}`, pong: `pong`},
	{name: "backpack", url: "wss://ws.backpack.exchange",
		sub: `{"method":"SUBSCRIBE","params":["depth.SOL_USDC"]}`, want: `"e":"depth"`, chain: numbers{last: number("u"), first: number("U")}},
	{name: "aster", url: "wss://fstream.asterdex.com/ws",
		sub: `{"method":"SUBSCRIBE","params":["btcusdt@depth@100ms"],"id":1}`, want: `"e":"depthUpdate"`, chain: numbers{last: number("u"), prev: number("pu")}},
}

// kucoin asks for a token: KuCoin has no constant URL.
func kucoin() (string, error) {
	c := http.Client{Timeout: 10 * time.Second}
	resp, err := c.Post("https://api.kucoin.com/api/v1/bullet-public", "application/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct {
		Data struct {
			Token   string
			Servers []struct{ Endpoint string } `json:"instanceServers"`
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", err
	}
	if len(r.Data.Servers) == 0 {
		return "", fmt.Errorf("no servers in the answer, %s", resp.Status)
	}
	return r.Data.Servers[0].Endpoint + "?token=" + r.Data.Token + "&connectId=1", nil
}

// htx answers {"ping": n}, which HTX sends every 5 seconds.
func htx(msg []byte) string {
	var m struct{ Ping int64 }
	if json.Unmarshal(msg, &m) != nil || m.Ping == 0 {
		return ""
	}
	return fmt.Sprintf(`{"pong":%d}`, m.Ping)
}

// bingx answers the text "Ping".
func bingx(msg []byte) string {
	if string(msg) == "Ping" {
		return "Pong"
	}
	return ""
}

// cryptocom answers public/heartbeat, sent every 30 seconds.
func cryptocom(msg []byte) string {
	var m struct {
		ID     int64
		Method string
	}
	if json.Unmarshal(msg, &m) != nil || m.Method != "public/heartbeat" {
		return ""
	}
	return fmt.Sprintf(`{"id":%d,"method":"public/respond-heartbeat"}`, m.ID)
}
