package shadowsocks_2022_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/proxy/shadowsocks_2022"
)

type streamWrites struct {
	bytes.Buffer
	calls int
}

func (w *streamWrites) Write(p []byte) (int, error) {
	w.calls++
	return w.Buffer.Write(p)
}

func TestStreamBatch(t *testing.T) {
	for _, name := range []string{MethodAES128GCM, MethodAES256GCM, MethodChaCha20Poly1305} {
		t.Run(name, func(t *testing.T) {
			method, _ := GetCipherMethod(name)
			aead, err := method.NewAEAD(make([]byte, method.KeySaltLength))
			if err != nil {
				t.Fatal(err)
			}
			var got streamWrites
			var want bytes.Buffer
			writer := NewStreamWriter(&got, aead)
			serial := NewStreamWriter(&want, aead)
			for _, test := range []struct {
				sizes  []int
				writes int
			}{
				{[]int{buf.Size, buf.Size, buf.Size, buf.Size}, 1},
				{[]int{0, 0}, 0},
				{[]int{0, 1, MaxPacketSize + 1, 0, 1234}, 3},
				{[]int{17}, 1},
			} {
				got.calls = 0
				var mb buf.MultiBuffer
				for i, size := range test.sizes {
					p := bytes.Repeat([]byte{byte(i + 1)}, size)
					mb = append(mb, buf.FromBytes(p))
					if _, err := serial.Write(p); err != nil {
						t.Fatal(err)
					}
				}
				if err := writer.WriteMultiBuffer(mb); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("wire bytes changed for %v", test.sizes)
				}
				if got.calls != test.writes {
					t.Errorf("%v took %d writes, want %d", test.sizes, got.calls, test.writes)
				}
			}
		})
	}
}

func TestStreamBatchWriteError(t *testing.T) {
	method, _ := GetCipherMethod(MethodAES128GCM)
	aead, err := method.NewAEAD(make([]byte, method.KeySaltLength))
	if err != nil {
		t.Fatal(err)
	}
	mb := buf.MergeBytes(nil, make([]byte, 2*buf.Size))
	if err := NewStreamWriter(shortStreamWriter{}, aead).WriteMultiBuffer(mb); err != io.ErrShortWrite {
		t.Fatalf("short write returned %v", err)
	}
	if mb[0] != nil || mb[1] != nil {
		t.Fatal("failed write did not release all buffers")
	}

	dst := &limitedStreamWriter{remaining: 1, err: io.ErrClosedPipe}
	mb = buf.MultiBuffer{buf.FromBytes([]byte{1}), buf.FromBytes(make([]byte, MaxPacketSize))}
	if err := NewStreamWriter(dst, aead).WriteMultiBuffer(mb); err != io.ErrClosedPipe {
		t.Fatalf("intermediate flush returned %v", err)
	}
}
