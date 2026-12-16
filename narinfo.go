package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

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

func (p PathInfo) narHashPrefixed() string {
	return "sha256:" + p.NarHash
}

// Fingerprint returns the Nix binary cache fingerprint that is signed.
func (p PathInfo) Fingerprint() string {
	refs := append([]string(nil), p.References...)
	sort.Strings(refs)
	return "1;" + p.StorePath + ";" + p.narHashPrefixed() + ";" +
		strconv.FormatInt(p.NarSize, 10) + ";" + strings.Join(refs, ",")
}

func baseName(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[i+1:]
	}
	return path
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

// renderNarInfo renders a .narinfo document in the format produced by
// nix-serve.
func renderNarInfo(hashPart string, info PathInfo, key *SigningKey) string {
	var b strings.Builder
	fmt.Fprintf(&b, "StorePath: %s\n", info.StorePath)
	fmt.Fprintf(&b, "URL: nar/%s-%s.nar\n", hashPart, info.NarHash)
	b.WriteString("Compression: none\n")
	fmt.Fprintf(&b, "NarHash: sha256:%s\n", info.NarHash)
	fmt.Fprintf(&b, "NarSize: %d\n", info.NarSize)
	if len(info.References) > 0 {
		refs := append([]string(nil), info.References...)
		sort.Strings(refs)
		for i := range refs {
			refs[i] = baseName(refs[i])
		}
		fmt.Fprintf(&b, "References: %s\n", strings.Join(refs, " "))
	}
	if info.Deriver != "" && info.Deriver != "unknown-deriver" {
		fmt.Fprintf(&b, "Deriver: %s\n", baseName(info.Deriver))
	}
	if key != nil {
		fmt.Fprintf(&b, "Sig: %s\n", key.Sign(info.Fingerprint()))
	} else {
		for _, sig := range info.Signatures {
			fmt.Fprintf(&b, "Sig: %s\n", sig)
		}
	}
	return b.String()
}

// parseNarHash converts a Nix JSON path-info hash (SRI, "sha256:<base32>",
// etc.) into the legacy base32 form used in narinfo files.
func parseNarHash(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, "sha256-"):
		raw, err := decodeBase64(strings.TrimPrefix(s, "sha256-"))
		if err != nil {
			return "", fmt.Errorf("invalid nar hash %q: %w", s, err)
		}
		if len(raw) != 32 {
			return "", fmt.Errorf("invalid nar hash %q: got %d bytes, want 32", s, len(raw))
		}
		return encodeNix32(raw), nil
	case strings.HasPrefix(s, "sha256:"):
		rest := strings.TrimPrefix(s, "sha256:")
		if len(rest) == nix32EncodedLen(32) {
			raw, err := decodeNix32(rest)
			if err == nil && len(raw) == 32 {
				return rest, nil
			}
		}
		if raw, err := decodeBase64(rest); err == nil && len(raw) == 32 {
			return encodeNix32(raw), nil
		}
		return "", fmt.Errorf("invalid nar hash %q", s)
	default:
		return "", fmt.Errorf("unsupported nar hash format %q", s)
	}
}
