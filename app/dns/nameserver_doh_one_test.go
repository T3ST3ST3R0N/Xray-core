package dns

import (
	"context"
	gonet "net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/http2"
)

// A "+one" query that times out must close its connection, not leave it to the idle timer.
func TestDoHOneConnClosedAfterTimeout(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				defer open.Add(-1)
				(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					<-r.Context().Done() // never answers
				})})
			}()
		}
	}()

	u, _ := url.Parse("h2c://" + ln.Addr().String() + "/dns-query")
	s := NewDoHNameServer(u, nil, true, false, false, 0, net.IP(nil))
	s.oneConn = true
	for range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		if _, err := s.dohHTTPSContext(ctx, []byte{0}); err == nil {
			t.Fatal("query to a silent server succeeded")
		}
		cancel()
	}
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections still open after their queries timed out", open.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
