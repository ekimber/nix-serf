package store

import (
	"bytes"
	"errors"
	"log/slog"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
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

func TestNixStderrWriterLogsLines(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	w := newNixStderrWriter(logger, []any{"store_path", "/nix/store/abc-demo"})
	if _, err := w.Write([]byte("warning: one\nwarning: two\npartial")); err != nil {
		t.Fatal(err)
	}
	w.flush()

	out := buf.String()
	for _, want := range []string{
		`"store_path":"/nix/store/abc-demo"`,
		"warning: one",
		"warning: two",
		"partial",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log output missing %q:\n%s", want, out)
		}
	}
	if got := strings.Count(out, `"msg":"nix stderr"`); got != 3 {
		t.Fatalf("got %d nix stderr log records, want 3:\n%s", got, out)
	}
}

func TestNixStderrWriterBoundsOutput(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	w := newNixStderrWriter(logger, nil)
	w.maxTotal = 12
	w.maxLine = 8
	if _, err := w.Write([]byte("0123456789abcdef\nhidden-after-limit\n")); err != nil {
		t.Fatal(err)
	}
	w.flush()

	out := buf.String()
	if strings.Contains(out, "hidden-after-limit") {
		t.Fatalf("output was not capped:\n%s", out)
	}
	if !strings.Contains(out, `"msg":"nix stderr truncated"`) {
		t.Fatalf("missing truncation warning:\n%s", out)
	}
}

func TestCommandError(t *testing.T) {
	ce := &CommandError{
		Command:  "nix",
		Args:     []string{"log", "--", "/nix/store/x"},
		Duration: 12 * time.Millisecond,
		ExitCode: 2,
		Stderr:   "bad",
		Err:      errors.New("exit status 2"),
	}
	msg := ce.Error()
	for _, want := range []string{"nix", "status 2", "12ms", "bad"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("Error() = %q, missing %q", msg, want)
		}
	}
	if !errors.Is(ce, ce.Err) {
		t.Fatal("Unwrap did not return the underlying error")
	}
}

func TestCommandErrorExitCode(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.Command("sh", "-c", "echo oops >&2; exit 7")
	cmd.Stderr = &bytes.Buffer{}
	started := time.Now()
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected command failure")
	}
	ce := commandError("sh", []string{"-c"}, started, []byte("oops\n"), err)
	if ce.ExitCode != 7 {
		t.Fatalf("ExitCode = %d, want 7", ce.ExitCode)
	}
	if !strings.Contains(ce.Error(), "oops") || !strings.Contains(ce.Error(), "status 7") {
		t.Fatalf("Error() = %q", ce.Error())
	}
}
