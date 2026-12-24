package outbound

import (
	"context"
	"errors"
	gonet "net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type preConnDialer struct {
	internet.Dialer
	err     error
	dials   atomic.Int32
	servers chan gonet.Conn
}

func (d *preConnDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	if d.err != nil {
		return nil, d.err
	}
	client, server := gonet.Pipe()
	d.servers <- server
	return client, nil
}

func preConnHandler(t *testing.T, d *preConnDialer) *Handler {
	h := &Handler{parent: &proxyman.Handler{Transport: d}, server: &protocol.ServerSpec{}, testpre: 1}
	h.ctx, h.stop = context.WithCancel(t.Context())
	return h
}

func TestPreConnNeverWaitsOrGoesStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &preConnDialer{servers: make(chan gonet.Conn, 10)}
		h := preConnHandler(t, d)
		h.takePreConn()
		synctest.Wait()
		if h.takePreConn() == nil {
			t.Fatal("ready connection not used")
		}
		if h.takePreConn() != nil { // blocking here would return the next one
			t.Fatal("expected nil while the pool is empty")
		}

		<-d.servers
		time.Sleep(preConnLifetime + time.Second)
		synctest.Wait()
		if h.takePreConn() != nil {
			t.Fatal("stale connection used")
		}
		if _, err := (<-d.servers).Read(make([]byte, 1)); err == nil {
			t.Fatal("stale connection not closed")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if h.takePreConn() == nil {
			t.Fatal("pool not refilled")
		}

		h.stop()
		time.Sleep(time.Second) // the fake clock stops with this goroutine
	})
}

func TestPreConnBacksOff(t *testing.T) {
	d := &preConnDialer{err: errors.New("network is unreachable")}
	h := preConnHandler(t, d)
	defer h.stop()
	h.takePreConn()
	time.Sleep(300 * time.Millisecond)
	if n := d.dials.Load(); n != 1 {
		t.Fatalf("%d dials in 300ms, want 1", n)
	}
}
