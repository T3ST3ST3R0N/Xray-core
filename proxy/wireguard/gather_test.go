package wireguard

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/xtls/xray-core/common/buf"
)

// parts gives one of them in a read
type parts chan []byte

func (p parts) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b, ok := <-p
	if !ok {
		return nil, io.EOF
	}
	return buf.MergeBytes(nil, b), nil
}

// turns finishes a write when it is told to, with the error it is given
type turns struct {
	turn  chan error
	sizes []int
	data  []byte
}

func (w *turns) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := <-w.turn
	b := make([]byte, mb.Len())
	mb.Copy(b)
	buf.ReleaseMulti(mb)
	w.sizes, w.data = append(w.sizes, len(b)), append(w.data, b...)
	return err
}

// What comes while something is written is written at once after it, as much as may wait, and all of it by the end
func TestCopyGathered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		from, to := make(parts, 12), &turns{turn: make(chan error)}
		done := make(chan error, 1)
		go func() { done <- copyGathered(from, to) }()
		var data []byte
		for i := range cap(from) {
			part := bytes.Repeat([]byte{byte(i)}, buf.Size)
			data = append(data, part...)
			from <- part
			if i == 0 {
				synctest.Wait()
			}
		}
		close(from)
		// one part is written, 64 KB wait for that, and the next one is read but there is no room for it
		for _, left := range []int{2, 0, 0} {
			synctest.Wait()
			if len(from) != left || len(done) != 0 {
				t.Error("parts not read: ", len(from), ", expected ", left, ", done: ", len(done) != 0)
			}
			to.turn <- nil
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
		if expected := []int{buf.Size, 8 * buf.Size, 3 * buf.Size}; !slices.Equal(to.sizes, expected) {
			t.Error("written at once: ", to.sizes, ", expected ", expected)
		}
		if !bytes.Equal(to.data, data) {
			t.Error("something else was written than what was read")
		}
	})
}

// A failed write ends the copying, also when it is the last one
func TestCopyGatheredError(t *testing.T) {
	for _, n := range []int{1, 30} {
		synctest.Test(t, func(t *testing.T) {
			from, to := make(parts, n), &turns{turn: make(chan error, 1)}
			for range n {
				from <- make([]byte, buf.Size)
			}
			close(from)
			failed := errors.New("failed")
			to.turn <- failed
			if err := copyGathered(from, to); !errors.Is(err, failed) {
				t.Error("parts: ", n, ", error: ", err)
			}
			if len(to.sizes) != 1 {
				t.Error("parts: ", n, ", written after the failed write: ", to.sizes)
			}
		})
	}
}
