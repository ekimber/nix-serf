package narinfo

import (
	"fmt"
	"sort"
	"strings"

	"nix-serf/internal/signing"
	"nix-serf/internal/store"
)

func baseName(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[i+1:]
	}
	return path
}

// Render renders a .narinfo document in the format produced by nix-serve.
func Render(hashPart string, info store.PathInfo, key *signing.Key) string {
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
