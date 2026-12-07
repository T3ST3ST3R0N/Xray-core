//go:build unix

package internet

import "golang.org/x/sys/unix"

// sendOOB sends b on the connected socket fd with the TCP urgent (MSG_OOB) flag.
func sendOOB(fd uintptr, b []byte) (int, error) {
	return unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
}
