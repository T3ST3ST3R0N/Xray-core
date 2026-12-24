package shadowsocks_2022

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"lukechampine.com/blake3"
)

func refDeriveSubKey(out []byte, ctx string, psk, salt []byte) {
	km := make([]byte, len(psk)+len(salt))
	copy(km, psk)
	copy(km[len(psk):], salt)
	blake3.DeriveKey(out, ctx, km)
}

func TestDeriveSubKeyFastMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(2022, 0x535332303232))

	contexts := []string{
		ContextSessionSubKey,
		ContextIdentitySubKey,
		"shadowsocks 2022 custom unknown context",
		"",
	}

	type testCase struct {
		name    string
		pskLen  int
		saltLen int
		outLen  int
	}
	cases := []testCase{
		{"aes128-tcp", 16, 16, 16},
		{"aes256-tcp", 32, 32, 32},
		{"aes128-udp", 16, 8, 16},
		{"aes256-udp", 32, 8, 32},
		{"empty-input", 0, 0, 32},
		{"empty-output", 16, 16, 0},
		{"single-byte", 1, 0, 1},
		{"block-boundary-64-out-64", 32, 32, 64},
		{"fallback-km-65", 33, 32, 32},
		{"fallback-km-128", 64, 64, 32},
		{"fallback-out-65", 32, 32, 65},
		{"fallback-out-128", 16, 16, 128},
		{"fallback-both-large", 48, 48, 96},
	}

	for _, ctx := range contexts {
		for _, tc := range cases {
			psk := make([]byte, tc.pskLen)
			salt := make([]byte, tc.saltLen)
			for i := range psk {
				psk[i] = byte(rng.Uint32())
			}
			for i := range salt {
				salt[i] = byte(rng.Uint32())
			}

			want := make([]byte, tc.outLen)
			refDeriveSubKey(want, ctx, psk, salt)

			got := make([]byte, tc.outLen)
			deriveSubKeyInto(got, ctx, psk, salt)

			if !bytes.Equal(got, want) {
				t.Fatalf("ctx=%q case=%s: got %x, want %x", ctx, tc.name, got, want)
			}
		}
	}

	// Verify exported wrappers and randomized fuzz vectors across lengths 0..80.
	for i := range 256 {
		pskLen := rng.IntN(80)
		saltLen := rng.IntN(80)
		outLen := rng.IntN(80)
		psk := make([]byte, pskLen)
		salt := make([]byte, saltLen)
		for j := range psk {
			psk[j] = byte(rng.Uint32())
		}
		for j := range salt {
			salt[j] = byte(rng.Uint32())
		}

		for _, ctx := range []string{ContextSessionSubKey, ContextIdentitySubKey} {
			want := make([]byte, outLen)
			refDeriveSubKey(want, ctx, psk, salt)

			var got []byte
			if ctx == ContextSessionSubKey {
				got = DeriveSessionSubKey(psk, salt, outLen)
			} else {
				got = DeriveIdentitySubKey(psk, salt, outLen)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("iter %d ctx=%q psk=%d salt=%d out=%d: mismatch", i, ctx, pskLen, saltLen, outLen)
			}
		}
	}
}

func TestDecryptEIHMatchesReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(77, 99))
	for _, methodName := range []string{MethodAES128GCM, MethodAES256GCM} {
		method, err := GetCipherMethod(methodName)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 32 {
			masterPSK := make([]byte, method.KeySaltLength)
			userPSK := make([]byte, method.KeySaltLength)
			salt := make([]byte, method.KeySaltLength)
			for j := range masterPSK {
				masterPSK[j] = byte(rng.Uint32())
				userPSK[j] = byte(rng.Uint32())
				salt[j] = byte(rng.Uint32())
			}

			// Encrypt EIH using reference blake3.DeriveKey
			refKey := make([]byte, method.KeySaltLength)
			refDeriveSubKey(refKey, ContextIdentitySubKey, masterPSK, salt)
			block, err := method.NewBlock(refKey)
			if err != nil {
				t.Fatal(err)
			}
			wantHash := DeriveUserPSKHash(userPSK)
			var eih [AESBlockSize]byte
			block.Encrypt(eih[:], wantHash[:])

			gotHash, err := DecryptEIH(method, masterPSK, salt, eih[:])
			if err != nil {
				t.Fatalf("%s iter %d: %v", methodName, i, err)
			}
			if gotHash != wantHash {
				t.Fatalf("%s iter %d: got %x, want %x", methodName, i, gotHash, wantHash)
			}
		}
	}
}

func TestDeriveSubKeyIntoZeroAlloc(t *testing.T) {
	psk := make([]byte, 32)
	salt := make([]byte, 32)
	var out [32]byte
	for _, ctx := range []string{ContextSessionSubKey, ContextIdentitySubKey} {
		allocs := testing.AllocsPerRun(100, func() {
			deriveSubKeyInto(out[:], ctx, psk, salt)
		})
		if allocs != 0 {
			t.Fatalf("deriveSubKeyInto(%q) allocated %v times, want 0", ctx, allocs)
		}
	}
}

var (
	benchByteSink byte
	benchHashSink [AESBlockSize]byte
)

func BenchmarkDeriveSessionSubKey(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"16B", 16},
		{"32B", 32},
	} {
		psk := make([]byte, tc.size)
		salt := make([]byte, tc.size)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var acc byte
			for b.Loop() {
				k := DeriveSessionSubKey(psk, salt, tc.size)
				acc ^= k[0]
			}
			benchByteSink = acc
		})
		b.Run(tc.name+"/Into", func(b *testing.B) {
			var out [32]byte
			b.ReportAllocs()
			var acc byte
			for b.Loop() {
				deriveSubKeyInto(out[:tc.size], ContextSessionSubKey, psk, salt)
				acc ^= out[0]
			}
			benchByteSink = acc
		})
	}
}

func BenchmarkDeriveIdentitySubKey(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"16B", 16},
		{"32B", 32},
	} {
		psk := make([]byte, tc.size)
		salt := make([]byte, tc.size)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var acc byte
			for b.Loop() {
				k := DeriveIdentitySubKey(psk, salt, tc.size)
				acc ^= k[0]
			}
			benchByteSink = acc
		})
		b.Run(tc.name+"/Into", func(b *testing.B) {
			var out [32]byte
			b.ReportAllocs()
			var acc byte
			for b.Loop() {
				deriveSubKeyInto(out[:tc.size], ContextIdentitySubKey, psk, salt)
				acc ^= out[0]
			}
			benchByteSink = acc
		})
	}
}

func BenchmarkDecryptEIH(b *testing.B) {
	for _, methodName := range []string{MethodAES128GCM, MethodAES256GCM} {
		method, err := GetCipherMethod(methodName)
		if err != nil {
			b.Fatal(err)
		}
		key := make([]byte, method.KeySaltLength)
		salt := make([]byte, method.KeySaltLength)
		eih := make([]byte, AESBlockSize)
		b.Run(methodName, func(b *testing.B) {
			b.ReportAllocs()
			var h [AESBlockSize]byte
			for b.Loop() {
				var err error
				h, err = DecryptEIH(method, key, salt, eih)
				if err != nil {
					b.Fatal(err)
				}
			}
			benchHashSink = h
		})
	}
}
