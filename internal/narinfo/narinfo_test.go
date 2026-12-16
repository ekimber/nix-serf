package narinfo

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"

	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

func testKey(t *testing.T) (*signing.Key, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	key, err := signing.ParseSecretKey("test-cache-1:" + base64.StdEncoding.EncodeToString(priv))
	if err != nil {
		t.Fatal(err)
	}
	return key, pub
}

func TestRenderUnsigned(t *testing.T) {
	info := store.PathInfo{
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
	got := Render("00000000000000000000000000000000", info, nil)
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
		t.Fatalf("Render() =\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderMinimal(t *testing.T) {
	info := store.PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
	}
	got := Render("00000000000000000000000000000000", info, nil)
	if strings.Contains(got, "References:") || strings.Contains(got, "Deriver:") || strings.Contains(got, "Sig:") {
		t.Fatalf("minimal narinfo has unexpected optional fields:\n%s", got)
	}
}

func TestRenderSigned(t *testing.T) {
	key, pub := testKey(t)
	info := store.PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
		References: []string{
			"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
			"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
		},
		Signatures: []string{"old-1:should-be-replaced"},
	}

	out := Render("00000000000000000000000000000000", info, key)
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
	if !ed25519.Verify(pub, []byte(info.Fingerprint()), raw) {
		t.Fatal("narinfo signature did not verify")
	}
}
