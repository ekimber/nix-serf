package nixhash

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// nix32Alphabet is Nix's base32 alphabet (as used for store path hashes and
// for the legacy "sha256:<hash>" representation in narinfo files).
const nix32Alphabet = "0123456789abcdfghijklmnpqrsvwxyz"

var nix32Reverse = func() [256]int8 {
	var table [256]int8
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < len(nix32Alphabet); i++ {
		table[nix32Alphabet[i]] = int8(i)
	}
	return table
}()

func Nix32EncodedLen(n int) int {
	if n == 0 {
		return 0
	}
	return (n*8 + 4) / 5
}

// EncodeNix32 implements the same encoding as Nix's BaseNix32::encode.
func EncodeNix32(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	n := Nix32EncodedLen(len(data))
	out := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		b := i * 5
		byteIdx := b / 8
		bitOffset := b % 8
		c := data[byteIdx] >> bitOffset
		if byteIdx < len(data)-1 {
			c |= data[byteIdx+1] << (8 - bitOffset)
		}
		out[n-1-i] = nix32Alphabet[c&0x1f]
	}
	return string(out)
}

// DecodeNix32 implements the same decoding as Nix's BaseNix32::decode.
func DecodeNix32(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	res := make([]byte, 0, (len(s)*5+7)/8)
	for i := 0; i < len(s); i++ {
		c := s[len(s)-1-i]
		digit := nix32Reverse[c]
		if digit < 0 {
			return nil, fmt.Errorf("invalid character %q in nix32 string", c)
		}
		b := i * 5
		byteIdx := b / 8
		bitOffset := b % 8
		if len(res) < byteIdx+1 {
			res = append(res, make([]byte, byteIdx+1-len(res))...)
		}
		res[byteIdx] |= byte(digit) << bitOffset
		if digit>>(8-bitOffset) != 0 {
			if len(res) < byteIdx+2 {
				res = append(res, make([]byte, byteIdx+2-len(res))...)
			}
			res[byteIdx+1] |= byte(digit) >> (8 - bitOffset)
		}
	}
	return res, nil
}

// DecodeBase64 decodes the unpadded/padded base64 used by Nix (which also
// ignores whitespace and anything from '=' onwards).
func DecodeBase64(s string) ([]byte, error) {
	var b strings.Builder
	for _, c := range s {
		switch c {
		case '\n', '\r', ' ', '\t':
			continue
		case '=':
			goto done
		default:
			b.WriteRune(c)
		}
	}
done:
	raw := b.String()
	if raw == "" {
		return nil, fmt.Errorf("empty base64 string")
	}
	out, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func EncodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// ParseNarHash converts a Nix JSON path-info hash (SRI, "sha256:<base32>",
// etc.) into the legacy base32 form used in narinfo files.
func ParseNarHash(s string) (string, error) {
	switch {
	case strings.HasPrefix(s, "sha256-"):
		raw, err := DecodeBase64(strings.TrimPrefix(s, "sha256-"))
		if err != nil {
			return "", fmt.Errorf("invalid nar hash %q: %w", s, err)
		}
		if len(raw) != 32 {
			return "", fmt.Errorf("invalid nar hash %q: got %d bytes, want 32", s, len(raw))
		}
		return EncodeNix32(raw), nil
	case strings.HasPrefix(s, "sha256:"):
		rest := strings.TrimPrefix(s, "sha256:")
		if len(rest) == Nix32EncodedLen(32) {
			raw, err := DecodeNix32(rest)
			if err == nil && len(raw) == 32 {
				return rest, nil
			}
		}
		if raw, err := DecodeBase64(rest); err == nil && len(raw) == 32 {
			return EncodeNix32(raw), nil
		}
		return "", fmt.Errorf("invalid nar hash %q", s)
	default:
		return "", fmt.Errorf("unsupported nar hash format %q", s)
	}
}
