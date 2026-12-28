package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	privateKeyPrefix = "ed25519-seed:"
	publicKeyPrefix  = "ed25519:"
)

// KeyPair holds an Ed25519 key pair and its derived key id. The seed is kept
// so callers can write it once to an owner-only file; it is never printed.
type KeyPair struct {
	// Seed is the 32-byte Ed25519 seed.
	Seed [ed25519.SeedSize]byte
	// Private is the derived Ed25519 private key.
	Private ed25519.PrivateKey
	// Public is the derived Ed25519 public key.
	Public ed25519.PublicKey
	// KID is the derived 16-character lowercase hex key id.
	KID string
}

// GenerateKey creates a new random Ed25519 key pair.
func GenerateKey() (*KeyPair, error) {
	var seed [ed25519.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("reading randomness: %w", err)
	}
	return KeyPairFromSeed(seed[:])
}

// KeyPairFromSeed derives a key pair from a 32-byte Ed25519 seed.
func KeyPairFromSeed(seed []byte) (*KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("ed25519 seed must be 32 bytes")
	}
	var s [ed25519.SeedSize]byte
	copy(s[:], seed)
	priv := ed25519.NewKeyFromSeed(s[:])
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{
		Seed:    s,
		Private: priv,
		Public:  append(ed25519.PublicKey(nil), pub...),
		KID:     KeyID(pub),
	}, nil
}

// KeyID returns the key id: the first 8 bytes of SHA-256 over the raw 32-byte
// public key, encoded as 16 lowercase hex characters.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// PublicKeyText returns the "ed25519:<hex>" text form of a public key.
func PublicKeyText(pub ed25519.PublicKey) string {
	return publicKeyPrefix + hex.EncodeToString(pub)
}

// ParsePublicKeyText parses the "ed25519:<64 lowercase hex>" form.
func ParsePublicKeyText(s string) (ed25519.PublicKey, error) {
	if !strings.HasPrefix(s, publicKeyPrefix) {
		return nil, errors.New("public key must start with ed25519:")
	}
	hexPart := s[len(publicKeyPrefix):]
	raw, ok := decodeLowerHex(hexPart, ed25519.PublicKeySize)
	if !ok {
		return nil, errors.New("public key must be 64 lowercase hex characters")
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePublicKeyFile parses a public key file: one line, ed25519:<hex>,
// optionally followed by a single LF.
func ParsePublicKeyFile(data []byte) (ed25519.PublicKey, error) {
	line := bytes.TrimSuffix(data, []byte("\n"))
	if bytes.ContainsAny(line, "\r\n") {
		return nil, errors.New("public key file must contain exactly one line")
	}
	pub, err := ParsePublicKeyText(string(line))
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// FormatPublicKeyFile renders the canonical public key file contents.
func FormatPublicKeyFile(pub ed25519.PublicKey) string {
	return PublicKeyText(pub) + "\n"
}

// ParsePrivateKeyFile parses a private key file: one line,
// ed25519-seed:<64 lowercase hex>, optionally followed by one LF.
func ParsePrivateKeyFile(data []byte) (ed25519.PrivateKey, error) {
	line := bytes.TrimSuffix(data, []byte("\n"))
	if bytes.ContainsAny(line, "\r\n") {
		return nil, errors.New("private key file must contain exactly one line")
	}
	if !strings.HasPrefix(string(line), privateKeyPrefix) {
		return nil, errors.New("private key must start with ed25519-seed:")
	}
	hexPart := string(line[len(privateKeyPrefix):])
	seed, ok := decodeLowerHex(hexPart, ed25519.SeedSize)
	if !ok {
		return nil, errors.New("private key seed must be 64 lowercase hex characters")
	}
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return kp.Private, nil
}

// FormatPrivateKeyFile renders the canonical private key file contents.
func FormatPrivateKeyFile(priv ed25519.PrivateKey) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key length")
	}
	seed := priv.Seed()
	return privateKeyPrefix + hex.EncodeToString(seed) + "\n", nil
}

func decodeLowerHex(s string, wantBytes int) ([]byte, bool) {
	if len(s) != wantBytes*2 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return nil, false
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != wantBytes {
		return nil, false
	}
	return raw, true
}

// Scalar L of the Ed25519 group order in little-endian form.
var ed25519OrderL = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

// scalarLessThanL reports whether the little-endian 32-byte scalar s is
// strictly less than the Ed25519 group order L.
func scalarLessThanL(s []byte) bool {
	if len(s) != 32 {
		return false
	}
	for i := 31; i >= 0; i-- {
		if s[i] < ed25519OrderL[i] {
			return true
		}
		if s[i] > ed25519OrderL[i] {
			return false
		}
	}
	return false
}

// VerifySignature verifies a pure Ed25519 signature over msg, enforcing the
// canonical S < L requirement from the specification. The standard library
// uses the cofactorless verification equation.
func VerifySignature(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if !scalarLessThanL(sig[32:]) {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// Sign produces a deterministic pure Ed25519 signature over msg.
func Sign(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private key length")
	}
	return ed25519.Sign(priv, msg), nil
}
