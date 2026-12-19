package shadowsocks_2022

import (
	"io"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
)

// maxAhead is the most that is read at once. It holds eight chunks of the size official clients send, or one of
// the largest size, which no buffer of bytespool does.
const maxAhead = 72 << 10

var aheadPool = sync.Pool{New: func() any { return new([maxAhead]byte) }}

// aheadReader reads more than it is asked for when more has arrived, to save system calls. It holds a buffer only
// while something is left in it, so a connection holds none while it waits for its next chunk.
type aheadReader struct {
	io.Reader
	buffer []byte
	left   []byte // the part of buffer that is still to be handed out
	full   bool   // the last read filled the buffer, so more has probably arrived
	length int    // of the next chunk, if that is decrypted already
	err    error  // found behind good chunks, for the call after the one that returns them
}

func (r *aheadReader) Read(p []byte) (int, error) {
	if len(r.left) == 0 && len(p) <= 2+AEADTagSize {
		// This waits for the length of the next chunk, maybe for minutes, so it takes no buffer yet.
		return r.Reader.Read(p)
	}
	b, err := r.next(len(p))
	n := copy(p, b)
	r.release()
	return n, err
}

// next returns the next size bytes, which are valid until the buffer is released or filled again.
func (r *aheadReader) next(size int) ([]byte, error) {
	if len(r.left) < size {
		if err := r.fill(size); err != nil {
			return nil, err
		}
	}
	b := r.left[:size]
	r.left = r.left[size:]
	return b, nil
}

// fill waits until size bytes are left, and takes what else has arrived.
func (r *aheadReader) fill(size int) error {
	chunk := size + 2 + AEADTagSize // with the length of the one behind it
	var buffer []byte
	if r.full || chunk > 32<<10 {
		// Read whole chunks of this size. If all are alike, as in an upload, no part of a chunk is left that would
		// have to be held and moved.
		buffer = aheadPool.Get().(*[maxAhead]byte)[:maxAhead/chunk*chunk]
	} else {
		// The rest of a chunk may be long in coming too, so wait for it with no more than it needs.
		buffer = bytespool.Alloc(int32(chunk))
	}
	n := copy(buffer, r.left)
	r.left = nil
	r.release()
	r.buffer = buffer

	more, err := io.ReadAtLeast(r.Reader, buffer[n:], size-n)
	if err != nil {
		r.release()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	r.left = buffer[:n+more]
	r.full = len(r.left) == len(buffer)
	return nil
}

// release gives the buffer back if nothing is left in it.
func (r *aheadReader) release() {
	if len(r.left) > 0 {
		return
	}
	if cap(r.buffer) == maxAhead {
		aheadPool.Put((*[maxAhead]byte)(r.buffer[:maxAhead]))
	} else {
		bytespool.Free(r.buffer)
	}
	r.buffer = nil
}

// readArrived returns the plaintext of every chunk that has arrived, and waits only for the first.
func (r *StreamReader) readArrived() (buf.MultiBuffer, error) {
	mb, err := r.readChunk(nil)
	for err == nil && r.arrived() {
		mb, r.reader.err = r.readChunk(mb)
	}
	r.reader.release()
	return mb, err
}

// arrived decrypts the length of the next chunk if that is here, and tells whether the rest is too.
func (r *StreamReader) arrived() bool {
	if r.reader.err != nil || len(r.reader.left) < len(r.lenBuf) {
		return false
	}
	r.reader.length, r.reader.err = r.readLength()
	return r.reader.err == nil && len(r.reader.left) >= r.reader.length+AEADTagSize
}

// readChunk appends the plaintext of the next chunk to mb, in buffers of at most buf.Size as Vision needs them.
// After an error, mb is what it was.
func (r *StreamReader) readChunk(mb buf.MultiBuffer) (buf.MultiBuffer, error) {
	length, err := r.readLength()
	if err != nil {
		return mb, err
	}
	chunk, err := r.reader.next(length + AEADTagSize)
	if err != nil {
		return mb, err
	}
	// A chunk that fills most of a buffer gets one for itself. Others are copied, to join small ones and to split
	// large ones.
	plain := chunk[:0]
	alone := length > buf.Size/2 && length <= buf.Size
	if alone {
		plain = bytespool.Alloc(buf.Size)[:0]
	}
	plain, err = r.cipher.Open(plain, r.nonce[:], chunk, nil)
	if err != nil {
		return mb, errors.New("failed to decrypt chunk payload").Base(err)
	}
	IncreaseNonce(r.nonce[:])
	if alone {
		return append(mb, buf.NewExisted(plain)), nil
	}
	if len(mb) == 0 {
		mb = append(mb, buf.NewWithSize(int32(min(length+len(r.reader.left), buf.Size))))
	}
	return buf.MergeBytes(mb, plain), nil
}
