package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
}

func NewCLIStore(storeDir, nixBin string) *CLIStore {
	if nixBin == "" {
		nixBin = "nix"
	}
	return &CLIStore{storeDir: storeDir, nixBin: nixBin}
}

func nixPrefix() []string {
	return []string{"--extra-experimental-features", "nix-command"}
}

func (s *CLIStore) run(ctx context.Context, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, s.nixBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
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
		return "", fmt.Errorf("resolving hash part %q: %w: %s", hashPart, err, msg)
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
	stdout, stderr, err := s.queryPathInfoJSON(ctx, storePath)
	if err != nil {
		return PathInfo{}, fmt.Errorf("querying path info for %q: %w: %s", storePath, err, strings.TrimSpace(string(stderr)))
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

func (s *CLIStore) startStream(ctx context.Context, args ...string) (io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, s.nixBin, args...)
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &cmdStream{ReadCloser: stdout, cmd: cmd}, nil
}

func (s *CLIStore) DumpPath(ctx context.Context, storePath string) (io.ReadCloser, error) {
	args := append(nixPrefix(), "store", "dump-path", "--", storePath)
	return s.startStream(ctx, args...)
}

func (s *CLIStore) Log(ctx context.Context, storePath string) (io.ReadCloser, error) {
	args := append(nixPrefix(), "log", "--", storePath)
	return s.startStream(ctx, args...)
}

type cmdStream struct {
	io.ReadCloser
	cmd    *exec.Cmd
	mu     sync.Mutex
	closed bool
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
	if readErr != nil {
		return readErr
	}
	return waitErr
}
