package device

import (
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// Readers with a readiness notification can return the whole vector before blocking.
type readBatch struct {
	device *Device
	size   int
	wait   func()
	pool   *sync.Pool
	active *[][]byte
}

var sharedBatches sync.Pool

func (device *Device) newReadBatch(size int, reader any) readBatch {
	b := readBatch{device: device, size: size}
	if ready, ok := reader.(interface{ ReadWaiter() func() }); ok && size == conn.IdealBatchSize && PreallocatedBuffersPerPool == 0 {
		b.wait = ready.ReadWaiter()
		if b.wait != nil {
			b.pool = &sharedBatches
		}
	}
	return b
}

func (b *readBatch) acquire() [][]byte {
	if b.pool != nil {
		b.close()
		b.wait()
		b.active, _ = b.pool.Get().(*[][]byte)
	}
	if b.active == nil {
		packets := make([][]byte, b.size)
		for i := range packets {
			packets[i] = b.device.GetMessageBuffer()[:]
		}
		b.active = &packets
	}
	return *b.active
}

func (b *readBatch) close() {
	if b.active == nil {
		return
	}
	if b.pool != nil {
		b.pool.Put(b.active)
	} else {
		for _, packet := range *b.active {
			b.device.PutMessageBuffer((*[MaxMessageSize]byte)(packet))
		}
	}
	b.active = nil
}
