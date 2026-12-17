package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"nix-serf/internal/nixhash"
)

// ErrNotFound indicates that a store path does not exist in the store.
var ErrNotFound = errors.New("store path not found")

const (
	maxStderrCapture = 64 << 10
	maxStderrError   = 4 << 10
	maxStderrLog     = 64 << 10
	maxStderrLine    = 4 << 10
)

var discardLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// CommandError describes a failed nix subprocess invocation.
type CommandError struct {
	Command  string
	Args     []string
	Duration time.Duration
	ExitCode int
	Stderr   string
	Err      error
}

func (e *CommandError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "command %s", e.Command)
	if e.ExitCode >= 0 {
		fmt.Fprintf(&b, " exited with status %d after %s", e.ExitCode, e.Duration)
	} else {
		fmt.Fprintf(&b, " failed after %s", e.Duration)
		if e.Err != nil {
			fmt.Fprintf(&b, ": %v", e.Err)
		}
	}
	if e.Stderr != "" {
		b.WriteString(": ")
		b.WriteString(e.Stderr)
	}
	return b.String()
}

func (e *CommandError) Unwrap() error { return e.Err }

func commandError(command string, args []string, started time.Time, stderr []byte, err error) *CommandError {
	code := -1
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if c := ee.ExitCode(); c >= 0 {
			code = c
		}
	}
	return &CommandError{
		Command:  command,
		Args:     append([]string(nil), args...),
		Duration: time.Since(started),
		ExitCode: code,
		Stderr:   truncateStderr(stderr),
		Err:      err,
	}
}

func truncateStderr(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= maxStderrError {
		return s
	}
	s = s[:maxStderrError]
	s = strings.ToValidUTF8(s, "")
	return s + "... (truncated)"
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len() < c.max {
		room := c.max - c.buf.Len()
		if len(p) > room {
			_, _ = c.buf.Write(p[:room])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

// PathInfo is the subset of Nix store path metadata needed to serve a binary
// cache.
type PathInfo struct {
	// StorePath is the full store path, e.g. /nix/store/...-hello.
	StorePath string
	// NarHash is the NAR hash in Nix base32, without the "sha256:" prefix.
	NarHash string
	NarSize int64
	// References are full store paths.
	References []string
	// Deriver is the full derivation store path, or empty if unknown.
	Deriver string
	// Signatures are existing signatures from the store, if any.
	Signatures []string
}

// Fingerprint returns the Nix binary cache fingerprint that is signed.
func (p PathInfo) Fingerprint() string {
	refs := append([]string(nil), p.References...)
	sort.Strings(refs)
	return "1;" + p.StorePath + ";sha256:" + p.NarHash + ";" +
		strconv.FormatInt(p.NarSize, 10) + ";" + strings.Join(refs, ",")
}

// Store abstracts the Nix store operations needed by the HTTP server.
type Store interface {
	PathFromHashPart(ctx context.Context, hashPart string) (string, error)
	PathInfo(ctx context.Context, storePath string) (PathInfo, error)
	DumpPath(ctx context.Context, storePath string) (io.ReadCloser, error)
	Log(ctx context.Context, storePath string) (io.ReadCloser, error)
}

// CLIStore implements Store by invoking the Nix command-line interface.
type CLIStore struct {
	storeDir string
	nixBin   string
	logger   *slog.Logger
}

func NewCLIStore(storeDir, nixBin string, logger *slog.Logger) *CLIStore {
	if nixBin == "" {
		nixBin = "nix"
	}
	if logger == nil {
		logger = discardLogger
	}
	return &CLIStore{storeDir: storeDir, nixBin: nixBin, logger: logger}
}

func nixPrefix() []string {
	return []string{"--extra-experimental-features", "nix-command"}
}

func (s *CLIStore) run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, s.nixBin, args...)
	var stdout bytes.Buffer
	stderr := &cappedBuffer{max: maxStderrCapture}
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	started := time.Now()
	err := cmd.Run()
	if err != nil {
		return stdout.Bytes(), stderr.buf.Bytes(), commandError(s.nixBin, args, started, stderr.buf.Bytes(), err)
	}
	return stdout.Bytes(), stderr.buf.Bytes(), nil
}

func (s *CLIStore) PathFromHashPart(ctx context.Context, hashPart string) (string, error) {
	args := append(nixPrefix(), "store", "path-from-hash-part", hashPart)
	stdout, stderr, err := s.run(ctx, args...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if strings.Contains(msg, "no store path corresponding") ||
			strings.Contains(msg, "invalid hash part") {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("resolving hash part %q: %w", hashPart, err)
	}
	path := strings.TrimSpace(string(stdout))
	if path == "" {
		return "", ErrNotFound
	}
	return path, nil
}

type rawPathInfo struct {
	NarHash    string   `json:"narHash"`
	NarSize    int64    `json:"narSize"`
	References []string `json:"references"`
	Deriver    *string  `json:"deriver"`
	Signatures []string `json:"signatures"`
	StoreDir   string   `json:"storeDir"`
}

func (s *CLIStore) queryPathInfoJSON(ctx context.Context, storePath string) ([]byte, []byte, error) {
	args := append(nixPrefix(), "path-info", "--json", "--json-format", "1", "--", storePath)
	stdout, stderr, err := s.run(ctx, args...)
	if err != nil && strings.Contains(string(stderr), "--json-format") {
		// Older Nix versions don't know about --json-format; their default
		// JSON format is version 1.
		args = append(nixPrefix(), "path-info", "--json", "--", storePath)
		stdout, stderr, err = s.run(ctx, args...)
	}
	return stdout, stderr, err
}

func (s *CLIStore) PathInfo(ctx context.Context, storePath string) (PathInfo, error) {
	stdout, _, err := s.queryPathInfoJSON(ctx, storePath)
	if err != nil {
		return PathInfo{}, fmt.Errorf("querying path info for %q: %w", storePath, err)
	}
	return parsePathInfoJSON(s.storeDir, storePath, stdout)
}

func parsePathInfoJSON(storeDir, storePath string, data []byte) (PathInfo, error) {
	var entries map[string]*rawPathInfo
	if err := json.Unmarshal(data, &entries); err != nil {
		return PathInfo{}, fmt.Errorf("parsing path info for %q: %w", storePath, err)
	}
	raw, ok := entries[storePath]
	if !ok || raw == nil {
		return PathInfo{}, ErrNotFound
	}

	narHash, err := nixhash.ParseNarHash(raw.NarHash)
	if err != nil {
		return PathInfo{}, err
	}
	if raw.NarSize <= 0 {
		return PathInfo{}, fmt.Errorf("path %q has invalid NAR size %d", storePath, raw.NarSize)
	}

	if storeDir == "" {
		storeDir = raw.StoreDir
	}

	refs := make([]string, 0, len(raw.References))
	for _, ref := range raw.References {
		refs = append(refs, normalizeStorePath(storeDir, ref))
	}
	sort.Strings(refs)

	deriver := ""
	if raw.Deriver != nil {
		d := *raw.Deriver
		if d != "" && d != "unknown-deriver" {
			deriver = normalizeStorePath(storeDir, d)
		}
	}

	return PathInfo{
		StorePath:  storePath,
		NarHash:    narHash,
		NarSize:    raw.NarSize,
		References: refs,
		Deriver:    deriver,
		Signatures: raw.Signatures,
	}, nil
}

func normalizeStorePath(storeDir, path string) string {
	if path == "" {
		return ""
	}
	if strings.HasPrefix(path, "/") {
		return path
	}
	return strings.TrimRight(storeDir, "/") + "/" + path
}

func (s *CLIStore) startStream(ctx context.Context, storePath string, args ...string) (io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, s.nixBin, args...)
	stderr := newNixStderrWriter(s.logger, []any{
		"store_path", storePath,
		"command", s.nixBin,
	})
	cmd.Stderr = stderr
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	started := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, commandError(s.nixBin, args, started, stderr.Captured(), err)
	}
	return &cmdStream{
		ReadCloser: stdout,
		cmd:        cmd,
		started:    started,
		command:    s.nixBin,
		args:       args,
		stderr:     stderr,
	}, nil
}

func (s *CLIStore) DumpPath(ctx context.Context, storePath string) (io.ReadCloser, error) {
	args := append(nixPrefix(), "store", "dump-path", "--", storePath)
	return s.startStream(ctx, storePath, args...)
}

func (s *CLIStore) Log(ctx context.Context, storePath string) (io.ReadCloser, error) {
	args := append(nixPrefix(), "log", "--", storePath)
	return s.startStream(ctx, storePath, args...)
}

type cmdStream struct {
	io.ReadCloser
	cmd     *exec.Cmd
	mu      sync.Mutex
	closed  bool
	started time.Time
	command string
	args    []string
	stderr  *nixStderrWriter
}

func (s *cmdStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	readErr := s.ReadCloser.Close()
	waitErr := s.cmd.Wait()
	var captured []byte
	if s.stderr != nil {
		s.stderr.flush()
		captured = s.stderr.Captured()
	}
	if waitErr != nil {
		waitErr = commandError(s.command, s.args, s.started, captured, waitErr)
	}
	if readErr != nil {
		return readErr
	}
	return waitErr
}

// nixStderrWriter forwards nix subprocess stderr to the structured logger in
// bounded, line-oriented records instead of writing raw bytes to the process
// stderr.
type nixStderrWriter struct {
	logger     *slog.Logger
	attrs      []any
	maxTotal   int
	maxLine    int
	maxCapture int
	written    int
	truncated  bool
	skipLine   bool
	pending    []byte
	captured   bytes.Buffer
}

func newNixStderrWriter(logger *slog.Logger, attrs []any) *nixStderrWriter {
	if logger == nil {
		logger = discardLogger
	}
	return &nixStderrWriter{
		logger:     logger,
		attrs:      append([]any(nil), attrs...),
		maxTotal:   maxStderrLog,
		maxLine:    maxStderrLine,
		maxCapture: maxStderrError,
	}
}

func (w *nixStderrWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.maxCapture > 0 && w.captured.Len() < w.maxCapture {
		room := w.maxCapture - w.captured.Len()
		chunk := p
		if len(chunk) > room {
			chunk = chunk[:room]
		}
		_, _ = w.captured.Write(chunk)
	}
	for len(p) > 0 {
		if w.skipLine {
			if i := bytes.IndexByte(p, '\n'); i >= 0 {
				w.skipLine = false
				p = p[i+1:]
				continue
			}
			break
		}
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			w.pending = append(w.pending, p[:i]...)
			w.emit(w.pending, false)
			w.pending = w.pending[:0]
			p = p[i+1:]
			continue
		}
		w.pending = append(w.pending, p...)
		if len(w.pending) >= w.maxLine {
			w.emit(w.pending[:w.maxLine], true)
			w.pending = w.pending[:0]
			w.skipLine = true
		}
		break
	}
	return n, nil
}

func (w *nixStderrWriter) flush() {
	if len(w.pending) > 0 {
		w.emit(w.pending, false)
		w.pending = w.pending[:0]
	}
}

func (w *nixStderrWriter) Captured() []byte {
	return w.captured.Bytes()
}

func (w *nixStderrWriter) emit(line []byte, truncated bool) {
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return
	}
	if w.written >= w.maxTotal {
		w.logTruncation()
		return
	}
	if remaining := w.maxTotal - w.written; len(line) > remaining {
		line = line[:remaining]
		truncated = true
	}
	w.written += len(line) + 1
	text := strings.TrimSpace(strings.ToValidUTF8(string(line), ""))
	if text == "" {
		return
	}
	args := make([]any, 0, len(w.attrs)+3)
	args = append(args, w.attrs...)
	args = append(args, "line", text)
	if truncated {
		args = append(args, "truncated", true)
	}
	w.logger.Warn("nix stderr", args...)
}

func (w *nixStderrWriter) logTruncation() {
	if w.truncated {
		return
	}
	w.truncated = true
	args := make([]any, 0, len(w.attrs)+1)
	args = append(args, w.attrs...)
	args = append(args, "max_bytes", w.maxTotal)
	w.logger.Warn("nix stderr truncated", args...)
}
