package shadowsocks_2022

import (
	"bytes"
	"crypto/cipher"
	"io"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
)

// arrivals is a connection whose data arrives part by part.
type arrivals struct {
	parts   [][]byte
	arrived []byte
	reads   int
	total   int
	wait    func() // called when a read finds that nothing more has arrived
}

func (a *arrivals) Read(p []byte) (int, error) {
	a.reads++
	if len(a.arrived) == 0 {
		if a.wait != nil {
			a.wait()
		}
		if len(a.parts) == 0 {
			return 0, io.EOF
		}
		a.arrived, a.parts = a.parts[0], a.parts[1:]
	}
	n := copy(p, a.arrived)
	a.arrived = a.arrived[n:]
	a.total += n
	return n, nil
}

// testChunks returns chunks of the given payload sizes, all of their payload, and the cipher to read them with.
func testChunks(cipherName string, sizes ...int) ([][]byte, []byte, cipher.AEAD) {
	method, err := GetCipherMethod(cipherName)
	common.Must(err)
	aead, err := method.NewAEAD(make([]byte, method.KeySaltLength))
	common.Must(err)
	var wire bytes.Buffer
	writer := NewStreamWriter(&wire, aead)
	random := rand.NewChaCha8([32]byte{})
	var chunks [][]byte
	var payload []byte
	for _, size := range sizes {
		plain := make([]byte, size)
		common.Must2(random.Read(plain))
		common.Must(writer.WriteChunk(plain))
		payload = append(payload, plain...)
		chunks = append(chunks, bytes.Clone(wire.Bytes()))
		wire.Reset()
	}
	return chunks, payload, aead
}

func mustReadOnce(t *testing.T, r *StreamReader, want []byte) {
	t.Helper()
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if mb.String() != string(want) {
		t.Fatalf("one call returned %d bytes, which are not the expected %d", mb.Len(), len(want))
	}
	buf.ReleaseMulti(mb)
}

func mustReadAll(t *testing.T, r *StreamReader, want []byte) {
	t.Helper()
	var all buf.MultiBuffer
	for {
		mb, err := r.ReadMultiBuffer()
		all, _ = buf.MergeMulti(all, mb)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if all.String() != string(want) {
		t.Fatalf("the stream returned %d bytes, which are not the expected %d", all.Len(), len(want))
	}
	buf.ReleaseMulti(all)
}

func TestStreamReturnsAllArrivedChunks(t *testing.T) {
	chunks, payload, aead := testChunks(MethodAES128GCM, 100, 1, 200)
	conn := &arrivals{parts: [][]byte{bytes.Join(chunks, nil)}}
	mustReadOnce(t, NewStreamReader(conn, aead), payload)
	if conn.reads != 2 {
		t.Fatalf("%d reads, want one for the first length and one for the rest", conn.reads)
	}

	// An upload from an official client, which used to take two reads per chunk
	sizes := slices.Repeat([]int{buf.Size}, 64)
	chunks, payload, aead = testChunks(MethodAES128GCM, sizes...)
	conn = &arrivals{parts: [][]byte{bytes.Join(chunks, nil)}}
	mustReadAll(t, NewStreamReader(conn, aead), payload)
	if conn.reads > len(sizes)/4 {
		t.Fatalf("%d reads for %d chunks", conn.reads, len(sizes))
	}
}

func TestStreamChunkSplitOverReads(t *testing.T) {
	chunks, payload, aead := testChunks(MethodAES128GCM, 50, 60, 70)
	for split := range chunks[1] {
		first := append(bytes.Clone(chunks[0]), chunks[1][:split]...)
		second := append(bytes.Clone(chunks[1][split:]), chunks[2]...)

		// The first chunk must not wait for the rest of the second
		r := NewStreamReader(&arrivals{parts: [][]byte{first, second}}, aead)
		mustReadOnce(t, r, payload[:50])
		mustReadOnce(t, r, payload[50:])
		if _, err := r.ReadMultiBuffer(); err != io.EOF {
			t.Fatalf("split at %d: the stream ended with: %v", split, err)
		}

		// Nor may a connection that breaks off look like one that ended
		r = NewStreamReader(&arrivals{parts: [][]byte{first}}, aead)
		mustReadOnce(t, r, payload[:50])
		if mb, err := r.ReadMultiBuffer(); err == nil || (err == io.EOF) != (split == 0) || !mb.IsEmpty() {
			t.Fatalf("cut at %d: read %d bytes and: %v", split, mb.Len(), err)
		}
	}
}

func TestStreamTamperedChunkBehindGoodOnes(t *testing.T) {
	for _, name := range []string{MethodAES128GCM, MethodAES256GCM, MethodChaCha20Poly1305} {
		chunks, payload, aead := testChunks(name, 100, 200, 300)
		nonce := []byte{4, 11: 0} // two for each of the good chunks
		bad := map[string][]byte{"no length": aead.Seal(nil, nonce, []byte{0, 0}, nil)}
		for place, index := range map[string]int{"length": 0, "length tag": 17, "payload": 18, "payload tag": len(chunks[2]) - 1} {
			bad[place] = bytes.Clone(chunks[2])
			bad[place][index] ^= 1
		}
		for place, chunk := range bad {
			t.Run(name+"/"+place, func(t *testing.T) {
				r := NewStreamReader(&arrivals{parts: [][]byte{bytes.Join([][]byte{chunks[0], chunks[1], chunk}, nil)}}, aead)
				mustReadOnce(t, r, payload[:300])
				if mb, err := r.ReadMultiBuffer(); err == nil || err == io.EOF || !mb.IsEmpty() {
					t.Fatalf("read %d bytes and: %v", mb.Len(), err)
				}
				if n, err := r.Read(make([]byte, 10)); err == nil || err == io.EOF || n != 0 {
					t.Fatalf("then read %d bytes and: %v", n, err)
				}
			})
		}
	}
}

func TestStreamHoldsNoBufferWhileIdle(t *testing.T) {
	chunks, payload, aead := testChunks(MethodAES128GCM, 100, 8192, 8192, 65535, 1, 20000, 20000, 20000, 20000, 8192)
	last := chunks[9]
	conn := &arrivals{parts: [][]byte{chunks[0], bytes.Join(chunks[1:3], nil), chunks[3], chunks[4], bytes.Join(chunks[5:9], nil), last[:100], last[100:]}}
	r := NewStreamReader(conn, aead)
	conn.wait = func() {
		limit := 0
		if len(conn.parts) == 1 {
			limit = 16 << 10 // it waits for the rest of the last chunk, and needs a buffer for that
		}
		if held := cap(r.reader.buffer) + cap(r.buffer); held > limit {
			t.Errorf("holds buffers of %d bytes while it waits after %d bytes", held, conn.total)
		}
	}
	mustReadAll(t, r, payload)
}

// usePools writes to buffers from the pools, as other connections do.
func usePools() {
	var taken [][]byte
	for range 2 {
		for size := int32(1 << 10); size <= 64<<10; size *= 2 {
			taken = append(taken, bytespool.Alloc(size))
		}
		large := aheadPool.Get().(*[maxAhead]byte)
		defer aheadPool.Put(large)
		taken = append(taken, large[:])
	}
	for _, b := range taken {
		clear(b)
		bytespool.Free(b)
	}
}

// TestStreamRandomReads mixes both ways to read chunks of all sizes that arrive in any parts.
func TestStreamRandomReads(t *testing.T) {
	for seed := range uint64(300) {
		rng := rand.New(rand.NewPCG(seed, 0))
		sizes := make([]int, 1+rng.IntN(20))
		for i := range sizes {
			sizes[i] = 1 + rng.IntN([]int{50, 1500, 8192, 8210, 20000, MaxPacketSize}[rng.IntN(6)])
		}
		chunks, payload, aead := testChunks(MethodAES128GCM, sizes...)
		conn := &arrivals{}
		largest := 1 + rng.IntN(200000)
		for wire := bytes.Join(chunks, nil); len(wire) > 0; {
			n := min(1+rng.IntN(largest), len(wire))
			conn.parts = append(conn.parts, wire[:n])
			wire = wire[n:]
		}
		r := NewStreamReader(conn, aead)
		var all buf.MultiBuffer // kept to the end, to see that no later read writes to it
		conn.wait = func() {
			usePools()
			arrived, rest := 0, conn.total
			for _, size := range sizes {
				if rest < size+34 {
					break
				}
				arrived += size
				rest -= size + 34
			}
			if int(all.Len()) != arrived {
				t.Fatalf("seed %d: waits with %d bytes returned of %d that have arrived", seed, all.Len(), arrived)
			}
			if rest == 0 && r.reader.buffer != nil {
				t.Fatalf("seed %d: idle with a buffer", seed)
			}
		}
		for {
			var mb buf.MultiBuffer
			var err error
			if rng.IntN(3) == 0 {
				p := make([]byte, 1+rng.IntN(10000))
				var n int
				if n, err = r.Read(p); n > 0 {
					mb = buf.MultiBuffer{buf.FromBytes(p[:n])}
				}
			} else {
				mb, err = r.ReadMultiBuffer()
				for _, b := range mb {
					if b.IsEmpty() || b.Len() > buf.Size {
						t.Fatalf("seed %d: returned a buffer of %d bytes", seed, b.Len())
					}
				}
			}
			all, _ = buf.MergeMulti(all, mb)
			usePools()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
		}
		if all.String() != string(payload) {
			t.Fatalf("seed %d: payload changed", seed)
		}
		buf.ReleaseMulti(all)
	}
}
