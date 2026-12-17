package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

type fakeStore struct {
	paths map[string]string
	infos map[string]store.PathInfo
	nars  map[string][]byte
	logs  map[string][]byte
}

func (f *fakeStore) PathFromHashPart(_ context.Context, hashPart string) (string, error) {
	p, ok := f.paths[hashPart]
	if !ok {
		return "", store.ErrNotFound
	}
	return p, nil
}

func (f *fakeStore) PathInfo(_ context.Context, storePath string) (store.PathInfo, error) {
	info, ok := f.infos[storePath]
	if !ok {
		return store.PathInfo{}, store.ErrNotFound
	}
	return info, nil
}

func (f *fakeStore) DumpPath(_ context.Context, storePath string) (io.ReadCloser, error) {
	data, ok := f.nars[storePath]
	if !ok {
		return nil, store.ErrNotFound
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

func newTestKey(t *testing.T) *signing.Key {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	key, err := signing.ParseSecretKey("test-cache-1:" + base64.StdEncoding.EncodeToString(priv))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newTestServer(t *testing.T, key *signing.Key) (*httptest.Server, *fakeStore) {
	t.Helper()
	fs := &fakeStore{
		paths: map[string]string{testHashPart: testStorePath},
		infos: map[string]store.PathInfo{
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
	srv := New(fs, "/nix/store", 30, key, nil)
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

func TestNixCacheInfo(t *testing.T) {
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

func TestNarInfo(t *testing.T) {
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

func TestNarInfoSigned(t *testing.T) {
	key := newTestKey(t)
	ts, _ := newTestServer(t, key)
	_, body := get(t, ts.URL+"/"+testHashPart+".narinfo")
	if strings.Contains(body, "cache-1:existing") {
		t.Fatal("signed narinfo includes old signature")
	}
	if !strings.Contains(body, "Sig: test-cache-1:") {
		t.Fatalf("signed narinfo missing new signature:\n%s", body)
	}
}

func TestNotFoundAndMethod(t *testing.T) {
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

func TestNarContentLengthAndHead(t *testing.T) {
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

type failingStore struct {
	pathErr error
}

func (f failingStore) PathFromHashPart(_ context.Context, _ string) (string, error) {
	return "", f.pathErr
}

func (failingStore) PathInfo(_ context.Context, _ string) (store.PathInfo, error) {
	return store.PathInfo{}, store.ErrNotFound
}

func (failingStore) DumpPath(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, store.ErrNotFound
}

func (failingStore) Log(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, store.ErrNotFound
}

func TestInternalErrorLogsCommandDetails(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	cmdErr := &store.CommandError{
		Command:  "nix",
		Args:     []string{"store", "path-from-hash-part", testHashPart},
		Duration: 15 * time.Millisecond,
		ExitCode: 2,
		Stderr:   "boom",
		Err:      errors.New("exit status 2"),
	}
	srv := New(failingStore{pathErr: cmdErr}, "/nix/store", 30, nil, logger)
	req := httptest.NewRequest(http.MethodGet, "/"+testHashPart+".narinfo?token=secret", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	out := buf.String()
	for _, want := range []string{
		`"msg":"request failed"`,
		`"command":"nix"`,
		`"duration":"15ms"`,
		`"exit_status":2`,
		`"stderr":"boom"`,
		`"path":"/` + testHashPart + `.narinfo"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "?") {
		t.Fatalf("query string leaked into error log:\n%s", out)
	}
}

type closeErrReader struct {
	io.Reader
	err error
}

func (r *closeErrReader) Close() error { return r.err }

type logCloseErrStore struct{}

func (logCloseErrStore) PathFromHashPart(_ context.Context, _ string) (string, error) {
	return "", store.ErrNotFound
}

func (logCloseErrStore) PathInfo(_ context.Context, _ string) (store.PathInfo, error) {
	return store.PathInfo{}, store.ErrNotFound
}

func (logCloseErrStore) DumpPath(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, store.ErrNotFound
}

func (logCloseErrStore) Log(_ context.Context, _ string) (io.ReadCloser, error) {
	return &closeErrReader{
		Reader: strings.NewReader("log line\n"),
		err: &store.CommandError{
			Command:  "nix",
			Duration: time.Millisecond,
			ExitCode: 1,
			Stderr:   "log failed",
			Err:      errors.New("exit status 1"),
		},
	}, nil
}

func TestLogCloseErrorIsLogged(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	srv := New(logCloseErrStore{}, "/nix/store", 30, nil, logger)
	req := httptest.NewRequest(http.MethodGet, "/log/"+testHashPart+"-hello", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "log line\n" {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	out := buf.String()
	for _, want := range []string{
		`"msg":"nix log failed"`,
		`"store_path":"/nix/store/` + testHashPart + `-hello"`,
		`"exit_status":1`,
		`"stderr":"log failed"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output missing %q:\n%s", want, out)
		}
	}
}
