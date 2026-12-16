package main

import (
	"bytes"
	"testing"
)

func TestNix32RoundTrip(t *testing.T) {
	// sha256 NAR hash of a path in the local store, in SRI and Nix32 forms.
	// The raw digest is the base64 payload below.
	raw, err := decodeBase64("wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 {
		t.Fatalf("got %d bytes, want 32", len(raw))
	}
	const want = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
	if got := encodeNix32(raw); got != want {
		t.Fatalf("encodeNix32() = %q, want %q", got, want)
	}
	decoded, err := decodeNix32(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatalf("decodeNix32() = %x, want %x", decoded, raw)
	}
	if got := encodeNix32(nil); got != "" {
		t.Fatalf("encodeNix32(nil) = %q, want empty", got)
	}
	if _, err := decodeNix32("not!valid"); err == nil {
		t.Fatal("decodeNix32 accepted invalid input")
	}
}

func TestBase64DecodeLenient(t *testing.T) {
	raw, err := decodeBase64("AAEC\nAwQ=\n")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, []byte{0, 1, 2, 3, 4}) {
		t.Fatalf("got %x", raw)
	}
}
