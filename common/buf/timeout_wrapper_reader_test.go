package buf_test

import (
	"errors"
	"io"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type atomicCounter struct {
	v atomic.Int64
}

func (c *atomicCounter) Value() int64 {
	return c.v.Load()
}

func (c *atomicCounter) Set(v int64) int64 {
	return c.v.Swap(v)
}

func (c *atomicCounter) Add(v int64) int64 {
	return c.v.Add(v) - v
}

type funcReader func() (buf.MultiBuffer, error)

func (f funcReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return f()
}

func makeMultiBuffer(data string) buf.MultiBuffer {
	b := buf.New()
	_, _ = b.WriteString(data)
	return buf.MultiBuffer{b}
}

func TestTimeoutWrapperReaderImmediateNoGoroutineLeak(t *testing.T) {
	const iterations = 200
	const payload = "hello"

	counter := &atomicCounter{}
	r := &buf.TimeoutWrapperReader{
		Reader: funcReader(func() (buf.MultiBuffer, error) {
			return makeMultiBuffer(payload), nil
		}),
		Counter: counter,
	}

	// Warm up once before sampling baseline goroutine count.
	mb, err := r.ReadMultiBufferTimeout(5 * time.Second)
	if err != nil {
		t.Fatalf("warmup ReadMultiBufferTimeout failed: %v", err)
	}
	if mb.String() != payload {
		t.Fatalf("warmup got %q, want %q", mb.String(), payload)
	}
	buf.ReleaseMulti(mb)

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	for i := range iterations {
		mb, err := r.ReadMultiBufferTimeout(5 * time.Second)
		if err != nil {
			t.Fatalf("iteration %d: unexpected error: %v", i, err)
		}
		if mb.String() != payload {
			t.Fatalf("iteration %d: got %q, want %q", i, mb.String(), payload)
		}
		buf.ReleaseMulti(mb)
	}

	if got, want := counter.Value(), int64((iterations+1)*len(payload)); got != want {
		t.Fatalf("counter = %d, want %d", got, want)
	}

	// Give runtime a brief chance to park completed reader goroutines.
	deadline := time.Now().Add(500 * time.Millisecond)
	var afterGoroutines int
	for {
		runtime.GC()
		afterGoroutines = runtime.NumGoroutine()
		if afterGoroutines <= baseGoroutines+10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak detected: before=%d after=%d (delta=%d over %d iterations)",
				baseGoroutines, afterGoroutines, afterGoroutines-baseGoroutines, iterations)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTimeoutWrapperReaderTimeoutThenReadMultiBuffer(t *testing.T) {
	release := make(chan struct{})
	var reads atomic.Int32
	counter := &atomicCounter{}

	r := &buf.TimeoutWrapperReader{
		Reader: funcReader(func() (buf.MultiBuffer, error) {
			reads.Add(1)
			<-release
			return makeMultiBuffer("delayed"), nil
		}),
		Counter: counter,
	}

	mb, err := r.ReadMultiBufferTimeout(20 * time.Millisecond)
	if !errors.Is(err, buf.ErrReadTimeout) {
		t.Fatalf("first ReadMultiBufferTimeout err = %v, want %v", err, buf.ErrReadTimeout)
	}
	if mb != nil {
		t.Fatalf("first ReadMultiBufferTimeout mb = %v, want nil", mb)
	}
	if counter.Value() != 0 {
		t.Fatalf("counter after timeout = %d, want 0", counter.Value())
	}

	close(release)

	mb, err = r.ReadMultiBuffer()
	if err != nil {
		t.Fatalf("ReadMultiBuffer err = %v, want nil", err)
	}
	defer buf.ReleaseMulti(mb)

	if mb.String() != "delayed" {
		t.Fatalf("ReadMultiBuffer got %q, want %q", mb.String(), "delayed")
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("underlying ReadMultiBuffer calls = %d, want 1", got)
	}
	if got, want := counter.Value(), int64(len("delayed")); got != want {
		t.Fatalf("counter = %d, want %d", got, want)
	}
}

func TestTimeoutWrapperReaderTimeoutThenReadMultiBufferTimeout(t *testing.T) {
	release := make(chan struct{})
	var reads atomic.Int32
	counter := &atomicCounter{}

	r := &buf.TimeoutWrapperReader{
		Reader: funcReader(func() (buf.MultiBuffer, error) {
			reads.Add(1)
			<-release
			return makeMultiBuffer("eventually"), nil
		}),
		Counter: counter,
	}

	for attempt := range 2 {
		mb, err := r.ReadMultiBufferTimeout(15 * time.Millisecond)
		if !errors.Is(err, buf.ErrReadTimeout) {
			t.Fatalf("attempt %d: err = %v, want %v", attempt, err, buf.ErrReadTimeout)
		}
		if mb != nil {
			t.Fatalf("attempt %d: mb = %v, want nil", attempt, mb)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("underlying ReadMultiBuffer calls while pending = %d, want 1", got)
	}
	if counter.Value() != 0 {
		t.Fatalf("counter before completion = %d, want 0", counter.Value())
	}

	close(release)

	mb, err := r.ReadMultiBufferTimeout(time.Second)
	if err != nil {
		t.Fatalf("subsequent ReadMultiBufferTimeout err = %v, want nil", err)
	}
	defer buf.ReleaseMulti(mb)

	if mb.String() != "eventually" {
		t.Fatalf("subsequent ReadMultiBufferTimeout got %q, want %q", mb.String(), "eventually")
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("underlying ReadMultiBuffer calls = %d, want 1", got)
	}
	if got, want := counter.Value(), int64(len("eventually")); got != want {
		t.Fatalf("counter = %d, want %d", got, want)
	}
}

func TestTimeoutWrapperReaderNonPositiveDuration(t *testing.T) {
	release := make(chan struct{})
	readerDone := make(chan struct{})

	r := &buf.TimeoutWrapperReader{
		Reader: funcReader(func() (buf.MultiBuffer, error) {
			defer close(readerDone)
			<-release
			return makeMultiBuffer("late"), nil
		}),
	}
	defer func() {
		close(release)
		<-readerDone
		mb, _ := r.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
	}()

	for _, d := range []time.Duration{0, -time.Millisecond} {
		mb, err := r.ReadMultiBufferTimeout(d)
		if !errors.Is(err, buf.ErrReadTimeout) {
			t.Fatalf("duration %v: err = %v, want %v", d, err, buf.ErrReadTimeout)
		}
		if mb != nil {
			t.Fatalf("duration %v: mb = %v, want nil", d, mb)
		}
	}
}

func TestTimeoutWrapperReaderErrorPropagation(t *testing.T) {
	sentinel := errors.New("read failed")
	cases := []struct {
		name string
		err  error
	}{
		{name: "EOF", err: io.EOF},
		{name: "custom", err: sentinel},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counter := &atomicCounter{}
			r := &buf.TimeoutWrapperReader{
				Reader: funcReader(func() (buf.MultiBuffer, error) {
					return nil, tc.err
				}),
				Counter: counter,
			}

			mb, err := r.ReadMultiBufferTimeout(time.Second)
			if !errors.Is(err, tc.err) {
				t.Fatalf("ReadMultiBufferTimeout err = %v, want %v", err, tc.err)
			}
			if mb != nil {
				t.Fatalf("ReadMultiBufferTimeout mb = %v, want nil", mb)
			}
			if counter.Value() != 0 {
				t.Fatalf("counter = %d, want 0", counter.Value())
			}
		})
	}

	t.Run("partial_data_with_EOF", func(t *testing.T) {
		counter := &atomicCounter{}
		r := &buf.TimeoutWrapperReader{
			Reader: funcReader(func() (buf.MultiBuffer, error) {
				return makeMultiBuffer("tail"), io.EOF
			}),
			Counter: counter,
		}

		mb, err := r.ReadMultiBufferTimeout(time.Second)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("ReadMultiBufferTimeout err = %v, want %v", err, io.EOF)
		}
		defer buf.ReleaseMulti(mb)
		if mb.String() != "tail" {
			t.Fatalf("ReadMultiBufferTimeout got %q, want %q", mb.String(), "tail")
		}
		if got, want := counter.Value(), int64(len("tail")); got != want {
			t.Fatalf("counter = %d, want %d", got, want)
		}
	})
}

func BenchmarkTimeoutWrapperReaderImmediate(b *testing.B) {
	payload := make([]byte, 32)
	r := &buf.TimeoutWrapperReader{
		Reader: funcReader(func() (buf.MultiBuffer, error) {
			return buf.MultiBuffer{buf.FromBytes(payload)}, nil
		}),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mb, err := r.ReadMultiBufferTimeout(200 * time.Millisecond)
		if err != nil {
			b.Fatal(err)
		}
		if mb.Len() != int32(len(payload)) {
			b.Fatalf("len = %d, want %d", mb.Len(), len(payload))
		}
	}
}
