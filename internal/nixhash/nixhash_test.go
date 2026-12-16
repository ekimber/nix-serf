package nixhash

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestNix32RoundTrip(t *testing.T) {
	// sha256 NAR hash of a path in the local store, in SRI and Nix32 forms.
	raw, err := DecodeBase64("wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=")
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 32 {
		t.Fatalf("got %d bytes, want 32", len(raw))
	}
	const want = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
	if got := EncodeNix32(raw); got != want {
		t.Fatalf("EncodeNix32() = %q, want %q", got, want)
	}
	decoded, err := DecodeNix32(want)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatalf("DecodeNix32() = %x, want %x", decoded, raw)
	}
	if got := EncodeNix32(nil); got != "" {
		t.Fatalf("EncodeNix32(nil) = %q, want empty", got)
	}
	if _, err := DecodeNix32("not!valid"); err == nil {
		t.Fatal("DecodeNix32 accepted invalid input")
	}
}

func TestBase64DecodeLenient(t *testing.T) {
	raw, err := DecodeBase64("AAEC\nAwQ=\n")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, []byte{0, 1, 2, 3, 4}) {
		t.Fatalf("got %x", raw)
	}
}

func TestParseNarHash(t *testing.T) {
	const want = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
	raw, err := DecodeBase64("wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=")
	if err != nil {
		t.Fatal(err)
	}
	tests := []string{
		"sha256-wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=",
		"sha256:" + want,
		"sha256:" + base64.StdEncoding.EncodeToString(raw),
	}
	for _, in := range tests {
		got, err := ParseNarHash(in)
		if err != nil {
			t.Fatalf("ParseNarHash(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("ParseNarHash(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "md5-abc", "sha256-abc", "sha256:short"} {
		if _, err := ParseNarHash(in); err == nil {
			t.Errorf("ParseNarHash(%q) succeeded, want error", in)
		}
	}
}
