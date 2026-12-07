//go:build unix

package internet

import (
	gonet "net"
	"testing"
)

// An urgent write the kernel takes only part of must fail, since the urgent mark then
// lands on one of the caller's bytes.
func TestDialModeOOBShortSendFails(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan gonet.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c // never read, so the write below can't fit
	}()
	conn, err := gonet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if c := <-accepted; c != nil {
		defer c.Close()
	}
	conn.(*gonet.TCPConn).SetWriteBuffer(4096)

	dc := newDialModeConn(conn, []dialStep{{v: 0}}, nil, false)
	if n, err := dc.Write(make([]byte, 16<<20)); err == nil {
		t.Fatalf("short urgent send reported success, n=%d", n)
	}
}
