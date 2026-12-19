package shadowsocks_2022

import (
	"bufio"
	"sync"

	"github.com/xtls/xray-core/common/buf"
)

var frameWriters = sync.Pool{
	New: func() any { return bufio.NewWriterSize(nil, MaxPacketSize+2+2*AEADTagSize) },
}

// Seal complete frames into a pooled writer. Flush before returning so
// responses never wait for another read or pin the batch buffer while idle.
func (w *StreamWriter) writeBatch(mb buf.MultiBuffer) error {
	dst, scratch := w.writer, w.buf
	bw := frameWriters.Get().(*bufio.Writer)
	bw.Reset(dst)
	w.writer = bw
	defer func() {
		w.writer, w.buf = dst, scratch
		bw.Reset(nil)
		frameWriters.Put(bw)
	}()
	for _, b := range mb {
		for p := b.Bytes(); len(p) > 0; {
			n := min(len(p), MaxPacketSize)
			if bw.Available() < n+2+2*AEADTagSize {
				if err := bw.Flush(); err != nil {
					return err
				}
			}
			w.buf = bw.AvailableBuffer()
			if err := w.WriteChunk(p[:n]); err != nil {
				return err
			}
			p = p[n:]
		}
	}
	return bw.Flush()
}
