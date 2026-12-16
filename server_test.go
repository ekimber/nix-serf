package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeStore struct {
	paths map[string]string
	infos map[string]PathInfo
	nars  map[string][]byte
	logs  map[string][]byte
}

func (f *fakeStore) PathFromHashPart(_ context.Context, hashPart string) (string, error) {
	p, ok := f.paths[hashPart]
	if !ok {
		return "", ErrNotFound
	}
	return p, nil
}

func (f *fakeStore) PathInfo(_ context.Context, storePath string) (PathInfo, error) {
	info, ok := f.infos[storePath]
	if !ok {
		return PathInfo{}, ErrNotFound
	}
	return info, nil
}

func (f *fakeStore) DumpPath(_ context.Context, storePath string) (io.ReadCloser, error) {
	data, ok := f.nars[storePath]
	if !ok {
		return nil, ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (f *fakeStore) Log(_ context.Context, storePath string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(f.logs[storePath])), nil
}

const (
	testHashPart  = "00000000000000000000000000000000"
	testStorePath = "/nix/store/" + testHashPart + "-hello"
	testNarHash   = "066f4kpvbyil6cf0in8b7sz4d35ym58kjkli867mrlpnj95c88n1"
)

func newTestServer(t *testing.T, key *SigningKey) (*httptest.Server, *fakeStore) {
	t.Helper()
	fs := &fakeStore{
		paths: map[string]string{testHashPart: testStorePath},
		infos: map[string]PathInfo{
			testStorePath: {
				StorePath: testStorePath,
				NarHash:   testNarHash,
				NarSize:   11,
				References: []string{
					"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
				},
				Deriver:    "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",
				Signatures: []string{"cache-1:existing"},
			},
		},
		nars: map[string][]byte{
			testStorePath: []byte("hello nar!!"),
		},
		logs: map[string][]byte{
			testStorePath: []byte("build log line\n"),
		},
	}
	srv := NewServer(fs, "/nix/store", 30, key, nil)
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, fs
}

func get(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestServerNixCacheInfo(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	resp, body := get(t, ts.URL+"/nix-cache-info")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	want := "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n"
	if body != want {
		t.Fatalf("body = %q, want %q", body, want)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestServerNarInfo(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	resp, body := get(t, ts.URL+"/"+testHashPart+".narinfo")
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/x-nix-narinfo" {
		t.Fatalf("Content-Type = %q", ct)
	}
	want := strings.Join([]string{
		"StorePath: " + testStorePath,
		"URL: nar/" + testHashPart + "-" + testNarHash + ".nar",
		"Compression: none",
		"NarHash: sha256:" + testNarHash,
		"NarSize: 11",
		"References: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bash",
		"Deriver: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-hello.drv",
		"Sig: cache-1:existing",
		"",
	}, "\n")
	if body != want {
		t.Fatalf("body =\n%s\nwant:\n%s", body, want)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("ContentLength = %d, want %d", resp.ContentLength, len(body))
	}
}

func TestServerNarInfoSigned(t *testing.T) {
	key, _ := testSigningKey(t)
	ts, _ := newTestServer(t, key)
	_, body := get(t, ts.URL+"/"+testHashPart+".narinfo")
	if strings.Contains(body, "cache-1:existing") {
		t.Fatal("signed narinfo includes old signature")
	}
	if !strings.Contains(body, "Sig: test-cache-1:") {
		t.Fatalf("signed narinfo missing new signature:\n%s", body)
	}
}

func TestServerNotFoundAndMethod(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	for _, tc := range []struct {
		path string
		code int
		body string
	}{
		{"/11111111111111111111111111111111.narinfo", 404, "No such path.\n"},
		{"/nar/11111111111111111111111111111111.nar", 404, "No such path.\n"},
		{"/nar/" + testHashPart + ".nar", 200, "hello nar!!"},
		{"/nar/" + testHashPart + "-" + testNarHash + ".nar", 200, "hello nar!!"},
		{"/nar/" + testHashPart + "-" + strings.Repeat("0", 52) + ".nar", 404, "Incorrect NAR hash. Maybe the path has been recreated.\n"},
		{"/log/" + testHashPart + "-hello", 200, "build log line\n"},
		{"/nope", 404, "File not found.\n"},
	} {
		resp, body := get(t, ts.URL+tc.path)
		if resp.StatusCode != tc.code || body != tc.body {
			t.Errorf("GET %s = (%d, %q), want (%d, %q)", tc.path, resp.StatusCode, body, tc.code, tc.body)
		}
	}

	resp, err := http.Post(ts.URL+"/nix-cache-info", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", resp.StatusCode)
	}
}

func TestServerNarContentLengthAndHead(t *testing.T) {
	ts, _ := newTestServer(t, nil)
	resp, body := get(t, ts.URL+"/nar/"+testHashPart+"-"+testNarHash+".nar")
	if resp.StatusCode != 200 || body != "hello nar!!" {
		t.Fatalf("GET NAR = (%d, %q)", resp.StatusCode, body)
	}
	if resp.ContentLength != 11 {
		t.Fatalf("ContentLength = %d, want 11", resp.ContentLength)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain" {
		t.Fatalf("Content-Type = %q", ct)
	}

	req, err := http.NewRequest(http.MethodHead, ts.URL+"/nar/"+testHashPart+"-"+testNarHash+".nar", nil)
	if err != nil {
		t.Fatal(err)
	}
	headResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer headResp.Body.Close()
	headBody, err := io.ReadAll(headResp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if headResp.StatusCode != 200 || len(headBody) != 0 || headResp.ContentLength != 11 {
		t.Fatalf("HEAD NAR = status %d, body %q, length %d", headResp.StatusCode, headBody, headResp.ContentLength)
	}
}
