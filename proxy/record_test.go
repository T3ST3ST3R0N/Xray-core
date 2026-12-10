package proxy

import (
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestCompleteRecordSplits(t *testing.T) {
	record := []byte{23, 3, 3, 0, 2, 'a', 'b'}
	stream := append(append([]byte{}, record...), record...)
	for n := 0; n <= len(stream); n++ {
		for split := 0; split <= n; split++ {
			mb := buf.MultiBuffer{buf.FromBytes(stream[:split]), buf.FromBytes(nil), buf.FromBytes(stream[split:n])}
			if got, want := IsCompleteRecord(mb), n%len(record) == 0; got != want {
				t.Fatalf("length %d split %d: got %v, want %v", n, split, got, want)
			}
		}
	}
	for _, bad := range [][]byte{{23, 3, 3, 0, 0}, {22, 3, 3, 0, 1, 0}, {23, 3, 2, 0, 1, 0}} {
		if IsCompleteRecord(buf.MultiBuffer{buf.FromBytes(bad)}) {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func BenchmarkCompleteRecord(b *testing.B) {
	data := make([]byte, 8192)
	copy(data, []byte{23, 3, 3, 0x1f, 0xfb})
	mb := buf.MultiBuffer{buf.FromBytes(data[:3]), buf.FromBytes(data[3:])}
	b.ReportAllocs()
	for b.Loop() {
		if !IsCompleteRecord(mb) {
			b.Fatal("record rejected")
		}
	}
}
