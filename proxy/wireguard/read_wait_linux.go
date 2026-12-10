package wireguard

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func waitReadable(raw syscall.RawConn) func() {
	if raw == nil {
		return nil
	}
	fds := []unix.PollFd{{Events: unix.POLLIN}}
	ready := func(fd uintptr) bool {
		fds[0].Fd = int32(fd)
		for {
			n, err := unix.Poll(fds, 0)
			if err != unix.EINTR {
				return n != 0 || err != nil
			}
		}
	}
	return func() { raw.Read(ready) }
}

func (b *bind) ReadWaiter() func() {
	b.mu.Lock()
	defer b.mu.Unlock()
	return waitReadable(b.raw)
}

func (t *kernelTun) ReadWaiter() func() {
	raw, err := t.File().SyscallConn()
	if err != nil {
		return nil
	}
	return waitReadable(raw)
}
