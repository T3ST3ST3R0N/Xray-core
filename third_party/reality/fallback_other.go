//go:build !linux

package reality

import (
	"net"
	"time"
)

func tcpIdleTime(net.Conn, net.Conn) func() time.Duration { return nil }
