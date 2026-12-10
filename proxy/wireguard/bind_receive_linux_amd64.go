package wireguard

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
)

func newBatchRead(raw syscall.RawConn, bc batchConn) batchRead {
	if raw == nil {
		return portableBatchRead(bc)
	}
	var msgs [conn.IdealBatchSize]unix.Mmsghdr
	var iov [conn.IdealBatchSize]unix.Iovec
	var names [conn.IdealBatchSize]unix.RawSockaddrInet6
	for i := range msgs {
		msgs[i].Hdr.Iov = &iov[i]
		msgs[i].Hdr.Iovlen = 1
		msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&names[i]))
	}
	var count, n int
	var errno syscall.Errno
	read := func(fd uintptr) bool {
		for {
			var r uintptr
			r, _, errno = unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&msgs[0])), uintptr(count), 0, 0, 0)
			if errno != unix.EINTR {
				n = int(r)
				return errno != unix.EAGAIN
			}
		}
	}
	return func(bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
		count = min(len(bufs), len(msgs))
		for i := range count {
			iov[i].Base = unsafe.SliceData(bufs[i])
			iov[i].SetLen(len(bufs[i]))
			msgs[i].Hdr.Namelen = unix.SizeofSockaddrInet6
		}
		err := raw.Read(read)
		// The caller replaces packet buffers between reads.
		clear(iov[:count])
		if err != nil {
			return 0, err
		}
		if errno != 0 {
			return 0, errno
		}
		for i := range n {
			name := &names[i]
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&name.Port))[:])
			var addr netip.Addr
			switch name.Family {
			case unix.AF_INET:
				addr = netip.AddrFrom4((*unix.RawSockaddrInet4)(unsafe.Pointer(name)).Addr)
			case unix.AF_INET6:
				addr = netip.AddrFrom16(name.Addr)
				if name.Scope_id != 0 {
					if iface, err := net.InterfaceByIndex(int(name.Scope_id)); err == nil {
						addr = addr.WithZone(iface.Name)
					} else {
						addr = addr.WithZone(strconv.FormatUint(uint64(name.Scope_id), 10))
					}
				}
			default:
				return 0, unix.EAFNOSUPPORT
			}
			addrs[i] = netip.AddrPortFrom(addr, port)
			sizes[i] = int(msgs[i].Len)
		}
		return n, nil
	}
}
