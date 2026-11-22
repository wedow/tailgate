package wireguard

import (
	"crypto/hmac"
	"hash"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	initialChainKey = blake2s.Sum256([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	initialHash     = mixHash(initialChainKey, []byte("WireGuard v1 zx2c4 Jason@zx2c4.com"))
	zeroNonce       [12]byte
)

func newBlake() hash.Hash { h, _ := blake2s.New256(nil); return h }

func mixHash(h [32]byte, data []byte) [32]byte {
	hash := newBlake()
	hash.Write(h[:])
	hash.Write(data)
	var result [32]byte
	hash.Sum(result[:0])
	return result
}

// kdf is the Noise HKDF with BLAKE2s. In the transport split, its first and
// second outputs are the initiator-send and responder-send keys respectively.
func kdf(chainKey [32]byte, input []byte) (a, b, c [32]byte) {
	h := hmac.New(newBlake, chainKey[:])
	h.Write(input)
	var secret [32]byte
	h.Sum(secret[:0])
	h = hmac.New(newBlake, secret[:])
	h.Write([]byte{1})
	h.Sum(a[:0])
	h.Reset()
	h.Write(a[:])
	h.Write([]byte{2})
	h.Sum(b[:0])
	h.Reset()
	h.Write(b[:])
	h.Write([]byte{3})
	h.Sum(c[:0])
	clear(secret[:])
	return
}

func open(key [32]byte, ciphertext []byte, ad [32]byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(key[:])
	return aead.Open(nil, zeroNonce[:], ciphertext, ad[:])
}
