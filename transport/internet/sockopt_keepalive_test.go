//go:build linux || darwin || freebsd

package internet

import (
	"syscall"
	"testing"
)

// tcpKeepAliveCount must not turn keepalive back on when idle or interval turns it off.
func TestKeepAliveCountKeepsKeepAliveOff(t *testing.T) {
	for _, config := range []*SocketConfig{
		{TcpKeepAliveIdle: -1, TcpKeepAliveCount: 3},
		{TcpKeepAliveInterval: -1, TcpKeepAliveCount: 3},
	} {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); err != nil {
			t.Fatal(err)
		}
		if err := applyInboundSocketOptions("tcp", uintptr(fd), config); err != nil {
			t.Fatal(err)
		}
		if err := applyOutboundSocketOptions("tcp", "", uintptr(fd), config); err != nil {
			t.Fatal(err)
		}
		on, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		syscall.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		if on != 0 {
			t.Errorf("keepalive is on with %v", config)
		}
	}
}
