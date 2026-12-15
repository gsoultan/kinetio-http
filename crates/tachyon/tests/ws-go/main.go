// An independent WebSocket client (gorilla/websocket) for tachyon's
// tests. Usage: ws-go host:port
package main

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func fail(format string, args ...any) {
	fmt.Printf("FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	addr := os.Args[1]
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		Subprotocols:     []string{"unknown", "chat"},
	}
	conn, resp, err := dialer.Dial("ws://"+addr+"/echo", http.Header{"Origin": {"http://example.test"}})
	if err != nil {
		fail("dial: %v", err)
	}
	if resp.StatusCode != 101 || conn.Subprotocol() != "chat" {
		fail("handshake: %d %q", resp.StatusCode, conn.Subprotocol())
	}
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// Text and binary echoes of several sizes, each length form.
	for _, size := range []int{0, 1, 125, 126, 65535, 65536, 300000} {
		text := strings.Repeat("héllo ", size/7+1)[:size/7*7]
		if err := conn.WriteMessage(websocket.TextMessage, []byte(text)); err != nil {
			fail("write text: %v", err)
		}
		kind, got, err := conn.ReadMessage()
		if err != nil || kind != websocket.TextMessage || string(got) != text {
			fail("text echo of %d: kind %d err %v", size, kind, err)
		}
		data := bytes.Repeat([]byte{0, 1, 2, 0xFF}, size/4+1)[:size]
		if err := conn.WriteMessage(websocket.BinaryMessage, data); err != nil {
			fail("write binary: %v", err)
		}
		kind, got, err = conn.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(got, data) {
			fail("binary echo of %d: kind %d err %v", size, kind, err)
		}
	}

	// A message sent in fragments comes back whole.
	w, err := conn.NextWriter(websocket.TextMessage)
	if err != nil {
		fail("writer: %v", err)
	}
	big := strings.Repeat("fragment ", 20000)
	for i := 0; i < len(big); i += 5000 {
		end := min(i+5000, len(big))
		if _, err := w.Write([]byte(big[i:end])); err != nil {
			fail("fragment: %v", err)
		}
	}
	w.Close()
	_, got, err := conn.ReadMessage()
	if err != nil || string(got) != big {
		fail("fragmented echo: %v", err)
	}

	// Ping gets a pong with the same payload.
	pong := make(chan string, 1)
	conn.SetPongHandler(func(data string) error { pong <- data; return nil })
	if err := conn.WriteControl(websocket.PingMessage, []byte("are you there"), time.Now().Add(time.Second)); err != nil {
		fail("ping: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("after ping")); err != nil {
		fail("write: %v", err)
	}
	if _, got, err := conn.ReadMessage(); err != nil || string(got) != "after ping" {
		fail("after ping: %v", err)
	}
	select {
	case data := <-pong:
		if data != "are you there" {
			fail("pong payload %q", data)
		}
	default:
		fail("no pong")
	}

	// The server pushes on request, pings us, then closes.
	var serverPing string
	conn.SetPingHandler(func(data string) error {
		serverPing = data
		return conn.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(time.Second))
	})
	if err := conn.WriteMessage(websocket.TextMessage, []byte("count 3")); err != nil {
		fail("write: %v", err)
	}
	for i := 0; i < 3; i++ {
		_, got, err := conn.ReadMessage()
		if err != nil || string(got) != fmt.Sprint(i) {
			fail("push %d: %q %v", i, got, err)
		}
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("bye")); err != nil {
		fail("write: %v", err)
	}
	_, _, err = conn.ReadMessage()
	closed, ok := err.(*websocket.CloseError)
	if !ok || closed.Code != 4001 || closed.Text != "as asked" {
		fail("close: %v", err)
	}
	if serverPing != "server ping" {
		fail("server ping %q", serverPing)
	}
	conn.Close()

	// The client closes first: the server echoes the code.
	conn, _, err = websocket.DefaultDialer.Dial("ws://"+addr+"/echo", nil)
	if err != nil {
		fail("dial: %v", err)
	}
	if conn.Subprotocol() != "" {
		fail("subprotocol %q", conn.Subprotocol())
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	msg := websocket.FormatCloseMessage(websocket.CloseGoingAway, "leaving")
	if err := conn.WriteControl(websocket.CloseMessage, msg, time.Now().Add(time.Second)); err != nil {
		fail("close: %v", err)
	}
	_, _, err = conn.ReadMessage()
	closed, ok = err.(*websocket.CloseError)
	if !ok || closed.Code != websocket.CloseGoingAway {
		fail("close echo: %v", err)
	}
	conn.Close()

	// A message over the server's limit ends the connection with 1009.
	conn, _, err = websocket.DefaultDialer.Dial("ws://"+addr+"/echo", nil)
	if err != nil {
		fail("dial: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	conn.WriteMessage(websocket.BinaryMessage, make([]byte, 3<<20))
	_, _, err = conn.ReadMessage()
	closed, ok = err.(*websocket.CloseError)
	if !ok || closed.Code != websocket.CloseMessageTooBig {
		fail("too big: %v", err)
	}
	conn.Close()

	// A plain request to the same route is told to upgrade.
	plain, err := http.Get("http://" + addr + "/echo")
	if err != nil || plain.StatusCode != 426 || plain.Header.Get("Sec-WebSocket-Version") != "13" {
		fail("plain GET: %v %v", plain, err)
	}
	fmt.Println("PASS")
}
