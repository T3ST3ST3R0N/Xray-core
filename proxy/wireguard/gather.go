package wireguard

import (
	"sync"

	"github.com/xtls/xray-core/common/buf"
)

// gatherSize is how much waits at most for what is written before it
const gatherSize = 64 << 10

// copyGathered is buf.Copy that goes on reading while it writes, and writes what has come by then at once.
// Most connections are read in parts of 8 KB or less, and a segment is no more than what is written at once:
// with small ones few packets are sent together, and each has a short packet at its end, where UDP GSO stops
func copyGathered(reader buf.Reader, writer buf.Writer, options ...buf.CopyOption) error {
	w := &gatherWriter{writer: writer}
	w.changed.L = &w.mu
	err := buf.Copy(reader, w, options...)
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.writing {
		w.changed.Wait()
	}
	if err == nil {
		err = w.err
	}
	return err
}

// gatherWriter writes in a goroutine that is there only while there is something to write
type gatherWriter struct {
	writer  buf.Writer
	mu      sync.Mutex
	changed sync.Cond
	waiting buf.MultiBuffer
	writing bool
	err     error
}

// WriteMultiBuffer implements buf.Writer. The error may be the one of an earlier write
func (w *gatherWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.err == nil && w.waiting.Len() >= gatherSize {
		w.changed.Wait()
	}
	if w.err != nil {
		buf.ReleaseMulti(mb)
		return w.err
	}
	w.waiting = append(w.waiting, mb...)
	if !w.writing {
		w.writing = true
		go w.write()
	}
	return nil
}

func (w *gatherWriter) write() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.err == nil && len(w.waiting) > 0 {
		mb := w.waiting
		w.waiting = nil
		w.changed.Broadcast()
		w.mu.Unlock()
		err := w.writer.WriteMultiBuffer(mb)
		w.mu.Lock()
		w.err = err
	}
	w.waiting = buf.ReleaseMulti(w.waiting)
	w.writing = false
	w.changed.Broadcast()
}
