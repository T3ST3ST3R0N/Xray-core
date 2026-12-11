//go:build !linux || !amd64

package wireguard

import "syscall"

func newBatchRead(_ syscall.RawConn, bc batchConn) (batchRead, func() bool) {
	return portableBatchRead(bc), nil
}
