package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	valid := map[string]slog.Level{
		"debug":   slog.LevelDebug,
		"INFO":    slog.LevelInfo,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
	}
	for in, want := range valid {
		got, err := parseLogLevel(in)
		if err != nil || got != want {
			t.Errorf("parseLogLevel(%q) = (%v, %v), want %v", in, got, err, want)
		}
	}
	if _, err := parseLogLevel("verbose"); err == nil {
		t.Error("parseLogLevel accepted an invalid level")
	}
}

func TestRedactNixRemote(t *testing.T) {
	cases := map[string]string{
		"":                                    "",
		"daemon":                              "daemon",
		"local":                               "local",
		"ssh://user:secret@example.org/nix":   "ssh://example.org/nix",
		"https://cache.example.org?token=abc": "https://cache.example.org",
		"ssh://user:secret@example.org?x=1#y": "ssh://example.org",
	}
	for in, want := range cases {
		if got := redactNixRemote(in); got != want {
			t.Errorf("redactNixRemote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAccessLogDestination(t *testing.T) {
	cases := map[string]string{
		"":     "disabled",
		"-":    "stdout",
		"/tmp": "/tmp",
	}
	for in, want := range cases {
		if got := accessLogDestination(in); got != want {
			t.Errorf("accessLogDestination(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenAppendLogFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	f, err := openAppendLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("access log mode = %o, want no group/other permissions", info.Mode().Perm())
	}

	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f, err = openAppendLogFile(link)
	if err == nil {
		f.Close()
		t.Fatal("openAppendLogFile followed a symlink")
	}
}
