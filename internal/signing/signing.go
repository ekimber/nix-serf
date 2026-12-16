package signing

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"

	"nix-serf/internal/nixhash"
)

// Key is a Nix binary cache signing key.
//
// A Nix secret key is stored as "<name>:<base64(ed25519 seed || public key)>".
type Key struct {
	Name       string
	PrivateKey ed25519.PrivateKey
}

// LoadKey reads a Nix secret key file, such as the ones produced by
// `nix-store --generate-binary-cache-key`.
func LoadKey(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSecretKey(string(data))
}

// ParseSecretKey parses a Nix secret key in "<name>:<base64>" format.
func ParseSecretKey(s string) (*Key, error) {
	s = strings.TrimSpace(s)
	name, encoded, ok := strings.Cut(s, ":")
	if !ok || name == "" || encoded == "" {
		return nil, fmt.Errorf("invalid secret key: expected name:base64")
	}
	raw, err := nixhash.DecodeBase64(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid secret key encoding: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid secret key: got %d bytes, want %d", len(raw), ed25519.PrivateKeySize)
	}
	key := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if !bytes.Equal(key[ed25519.SeedSize:], raw[ed25519.SeedSize:]) {
		return nil, fmt.Errorf("invalid secret key: public key does not match seed")
	}
	return &Key{Name: name, PrivateKey: key}, nil
}

// Sign returns a Nix signature string ("<name>:<base64 signature>") for the
// given fingerprinted path.
func (k *Key) Sign(fingerprint string) string {
	sig := ed25519.Sign(k.PrivateKey, []byte(fingerprint))
	return k.Name + ":" + nixhash.EncodeBase64(sig)
}
