package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func testSigningKey(t *testing.T) (*SigningKey, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	encoded := "test-cache-1:" + base64.StdEncoding.EncodeToString(priv)
	key, err := ParseSecretKey(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return key, pub
}

func TestParseSecretKeyAndSign(t *testing.T) {
	key, pub := testSigningKey(t)
	if key.Name != "test-cache-1" {
		t.Fatalf("name = %q", key.Name)
	}
	fingerprint := "1;/nix/store/x;sha256:abc;123;"
	sig := key.Sign(fingerprint)
	name, encoded, ok := strings.Cut(sig, ":")
	if !ok || name != key.Name {
		t.Fatalf("bad signature string %q", sig)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(fingerprint), raw) {
		t.Fatal("signature did not verify")
	}
}

func TestParseSecretKeyErrors(t *testing.T) {
	bads := []string{
		"",
		"no-colon",
		":abc",
		"name:",
		"name:notbase64!",
		"name:" + base64.StdEncoding.EncodeToString([]byte("short")),
	}
	for _, s := range bads {
		if _, err := ParseSecretKey(s); err == nil {
			t.Errorf("ParseSecretKey(%q) succeeded, want error", s)
		}
	}

	// A seed with a mismatched public key must be rejected.
	seed := bytes.Repeat([]byte{1}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	priv[63] ^= 0xff
	if _, err := ParseSecretKey("name:" + base64.StdEncoding.EncodeToString(priv)); err == nil {
		t.Error("ParseSecretKey accepted mismatched public key")
	}
}
