package reality

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// TCP_INFO reports activity without wrapping the sockets used by splice.
func tcpIdleTime(client, target net.Conn) func() time.Duration {
	fromClient, fromTarget := socketIdleTime(client), socketIdleTime(target)
	if fromClient == nil {
		return fromTarget
	}
	if fromTarget == nil {
		return fromClient
	}
	return func() time.Duration {
		return min(fromClient(), fromTarget())
	}
}

func socketIdleTime(conn net.Conn) func() time.Duration {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	idle := func() time.Duration {
		var info *unix.TCPInfo
		var sockErr error
		err := raw.Control(func(fd uintptr) {
			info, sockErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		})
		if err != nil || sockErr != nil {
			return -1
		}
		return time.Duration(min(info.Last_data_sent, info.Last_data_recv)) * time.Millisecond
	}
	if idle() < 0 {
		return nil
	}
	return idle
}
