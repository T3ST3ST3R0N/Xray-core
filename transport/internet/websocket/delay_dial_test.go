package websocket_test

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	. "github.com/xtls/xray-core/transport/internet/websocket"
)

// dialDelayedEcho dials, with early data on, a WebSocket server that echoes
// everything it gets after waiting echoDelay.
func dialDelayedEcho(t *testing.T, echoDelay time.Duration) net.Conn {
	t.Helper()
	port := tcp.PickPort()
	listen, err := ListenWS(context.Background(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName:     "websocket",
		ProtocolSettings: &Config{Path: "ws"},
	}, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			time.Sleep(echoDelay)
			io.Copy(conn, conn)
		}()
	})
	common.Must(err)
	t.Cleanup(func() { listen.Close() })

	conn, err := Dial(context.Background(), net.TCPDestination(net.DomainAddress("localhost"), port), &internet.MemoryStreamConfig{
		ProtocolName:     "websocket",
		ProtocolSettings: &Config{Path: "ws", Ed: 2048},
	})
	common.Must(err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// Concurrent first writes on an early-data conn must dial once and lose nothing.
func TestDelayDialConcurrentFirstWrites(t *testing.T) {
	conn := dialDelayedEcho(t, 0)
	const writers = 8
	var wg sync.WaitGroup
	for range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := conn.Write([]byte("x")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, writers)); err != nil {
		t.Fatal(err)
	}
}

// A zero deadline set before the dial clears an earlier one.
func TestDelayDialLaterZeroDeadlineClearsEarlierOne(t *testing.T) {
	conn := dialDelayedEcho(t, 600*time.Millisecond)
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	conn.SetReadDeadline(time.Time{})
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(conn, b); err != nil {
		t.Fatalf("read after the deadline was cleared: %v", err)
	}
}
