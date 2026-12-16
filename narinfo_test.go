package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseNarHash(t *testing.T) {
	const want = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
	raw, err := decodeBase64("wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=")
	if err != nil {
		t.Fatal(err)
	}
	tests := []string{
		"sha256-wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=",
		"sha256:" + want,
		"sha256:" + base64.StdEncoding.EncodeToString(raw),
	}
	for _, in := range tests {
		got, err := parseNarHash(in)
		if err != nil {
			t.Fatalf("parseNarHash(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("parseNarHash(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "md5-abc", "sha256-abc", "sha256:short"} {
		if _, err := parseNarHash(in); err == nil {
			t.Errorf("parseNarHash(%q) succeeded, want error", in)
		}
	}
}

func TestRenderNarInfoUnsigned(t *testing.T) {
	info := PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
		References: []string{
			"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
			"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
		},
		Deriver:    "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",
		Signatures: []string{"cache-1:abc", "other-1:def"},
	}
	got := renderNarInfo("00000000000000000000000000000000", info, nil)
	want := strings.Join([]string{
		"StorePath: /nix/store/00000000000000000000000000000000-hello",
		"URL: nar/00000000000000000000000000000000-066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1.nar",
		"Compression: none",
		"NarHash: sha256:066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		"NarSize: 1234",
		"References: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
		"Deriver: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",
		"Sig: cache-1:abc",
		"Sig: other-1:def",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("renderNarInfo() =\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderNarInfoMinimal(t *testing.T) {
	info := PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
	}
	got := renderNarInfo("00000000000000000000000000000000", info, nil)
	if strings.Contains(got, "References:") || strings.Contains(got, "Deriver:") || strings.Contains(got, "Sig:") {
		t.Fatalf("minimal narinfo has unexpected optional fields:\n%s", got)
	}
}

func TestFingerprintAndSigning(t *testing.T) {
	key, pub := testSigningKey(t)
	info := PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
		References: []string{
			"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
			"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
		},
		Signatures: []string{"old-1:should-be-replaced"},
	}
	wantFP := "1;/nix/store/00000000000000000000000000000000-hello;" +
		"sha256:066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1;1234;" +
		"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash," +
		"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc"
	if got := info.Fingerprint(); got != wantFP {
		t.Fatalf("Fingerprint() = %q, want %q", got, wantFP)
	}

	out := renderNarInfo("00000000000000000000000000000000", info, key)
	if strings.Contains(out, "old-1:should-be-replaced") {
		t.Fatal("signed narinfo kept old signature")
	}
	var sigLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Sig: ") {
			sigLine = strings.TrimPrefix(line, "Sig: ")
		}
	}
	if sigLine == "" {
		t.Fatalf("no Sig line in output:\n%s", out)
	}
	name, b64, ok := strings.Cut(sigLine, ":")
	if !ok || name != key.Name {
		t.Fatalf("bad sig line %q", sigLine)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(wantFP), raw) {
		t.Fatal("narinfo signature did not verify")
	}
}
