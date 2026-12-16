package store

import (
	"errors"
	"reflect"
	"testing"
)

func TestParsePathInfoJSON(t *testing.T) {
	const storePath = "/nix/store/00000000000000000000000000000000-hello"
	const narHash = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
	data := []byte(`{"/nix/store/00000000000000000000000000000000-hello":{` +
		`"narHash":"sha256-wSLESpL20lyPQZFOOVGpvoxGvj4L2QgcMzT6te8kzhg=",` +
		`"narSize":1234,` +
		`"references":["/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash"],` +
		`"deriver":"/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",` +
		`"signatures":["cache-1:abc"],` +
		`"storeDir":"/nix/store"}}`)

	info, err := parsePathInfoJSON("/nix/store", storePath, data)
	if err != nil {
		t.Fatal(err)
	}
	want := PathInfo{
		StorePath: storePath,
		NarHash:   narHash,
		NarSize:   1234,
		References: []string{
			"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
			"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
		},
		Deriver:    "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",
		Signatures: []string{"cache-1:abc"},
	}
	if !reflect.DeepEqual(info, want) {
		t.Fatalf("parsePathInfoJSON() = %#v, want %#v", info, want)
	}
}

func TestParsePathInfoJSONMissingOrNull(t *testing.T) {
	const storePath = "/nix/store/00000000000000000000000000000000-hello"
	for _, data := range []string{
		`{"/nix/store/00000000000000000000000000000000-hello":null}`,
		`{}`,
	} {
		_, err := parsePathInfoJSON("/nix/store", storePath, []byte(data))
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("parsePathInfoJSON(%s) error = %v, want ErrNotFound", data, err)
		}
	}
}

func TestFingerprint(t *testing.T) {
	info := PathInfo{
		StorePath: "/nix/store/00000000000000000000000000000000-hello",
		NarHash:   "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1",
		NarSize:   1234,
		References: []string{
			"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc",
			"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
		},
	}
	want := "1;/nix/store/00000000000000000000000000000000-hello;" +
		"sha256:066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1;1234;" +
		"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash," +
		"/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-glibc"
	if got := info.Fingerprint(); got != want {
		t.Fatalf("Fingerprint() = %q, want %q", got, want)
	}
}
