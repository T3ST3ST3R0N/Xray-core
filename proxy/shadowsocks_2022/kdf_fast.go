package shadowsocks_2022

import (
	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"
)

// Precomputed BLAKE3 derive-key context chaining values for the two fixed
// SIP022 context strings. Both context strings fit inside a single 64-byte
// BLAKE3 block, so their context IVs are constant and computed once at init.
var (
	sessionSubKeyContextCV  [8]uint32
	identitySubKeyContextCV [8]uint32
)

func init() {
	sessionSubKeyContextCV = computeDeriveKeyContextCV(ContextSessionSubKey)
	identitySubKeyContextCV = computeDeriveKeyContextCV(ContextIdentitySubKey)
}

func computeDeriveKeyContextCV(ctx string) [8]uint32 {
	var ctxBytes [guts.BlockSize]byte
	n := copy(ctxBytes[:], ctx)
	block := guts.PadBlock(ctxBytes[:n])
	var out [16]uint32
	guts.Compress(&out, &guts.IV, &block, 0, uint32(n), guts.FlagDeriveKeyContext|guts.FlagChunkStart|guts.FlagChunkEnd|guts.FlagRoot)
	return [8]uint32(out[:8])
}

// deriveSubKeyInto derives a BLAKE3 subkey into out without heap allocation on
// the SIP022 fast path (known context, len(psk)+len(salt) <= 64, len(out) <= 64).
func deriveSubKeyInto(out []byte, ctx string, psk, salt []byte) {
	var contextCV *[8]uint32
	switch ctx {
	case ContextSessionSubKey:
		contextCV = &sessionSubKeyContextCV
	case ContextIdentitySubKey:
		contextCV = &identitySubKeyContextCV
	}

	kmLen := len(psk) + len(salt)
	if contextCV == nil || kmLen > guts.BlockSize || len(out) > guts.BlockSize {
		keyMaterial := make([]byte, kmLen)
		copy(keyMaterial, psk)
		copy(keyMaterial[len(psk):], salt)
		tmp := make([]byte, len(out))
		blake3.DeriveKey(tmp, ctx, keyMaterial)
		copy(out, tmp)
		return
	}

	var keyMaterial [guts.BlockSize]byte
	copy(keyMaterial[:], psk)
	copy(keyMaterial[len(psk):], salt)

	block := guts.PadBlock(keyMaterial[:kmLen])
	var words [16]uint32
	guts.Compress(&words, contextCV, &block, 0, uint32(kmLen), guts.FlagDeriveKeyMaterial|guts.FlagChunkStart|guts.FlagChunkEnd|guts.FlagRoot)
	outBytes := guts.WordsToBytes(words)
	copy(out, outBytes[:len(out)])
}
