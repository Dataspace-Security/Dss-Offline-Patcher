package upgrade

import (
	"crypto/ed25519"
	"os"
	"regexp"
	"strings"
	"testing"

	"offpatch/internal/manifest"
)

// scripts/get-release.sh verifies a release before anyone installs it, using
// the same keys the console's own upgrade pins. It has to carry its own copy
// (it runs on a machine with no DSS Patcher on it yet), and a copy is exactly
// the kind of thing that goes stale: rotate the key here, and a script still
// trusting only the old one would reject every new release -- or, after the
// old key is retired, keep trusting a key that is no longer ours.
func TestGetReleaseKeysMatchThePinnedOnes(t *testing.T) {
	b, err := os.ReadFile("../../scripts/get-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	sh := string(b)

	block := regexp.MustCompile(`(?s)RELEASE_KEYS=\((.*?)\n\)`).FindStringSubmatch(sh)
	if block == nil {
		t.Fatal("scripts/get-release.sh no longer defines RELEASE_KEYS: it cannot verify a release")
	}
	inScript := regexp.MustCompile(`"([A-Za-z0-9+/=]+)"`).FindAllStringSubmatch(block[1], -1)
	got := map[string]bool{}
	for _, m := range inScript {
		got[m[1]] = true
	}
	want := map[string]bool{}
	for _, k := range releaseKeys {
		want[k] = true
	}
	for k := range want {
		if !got[k] {
			t.Errorf("release key %s is pinned here but not in scripts/get-release.sh: it would reject releases signed with it", manifest.KeyID(mustPub(t, k)))
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("scripts/get-release.sh trusts %q, which is not a pinned release key: it would accept a release this product refuses", k)
		}
	}
}

// The script builds the PEM public key by gluing a fixed Ed25519 SPKI header
// onto the key exactly as pinned, so there is no second copy in another
// format. That only works while the header is right and the key is 32 bytes,
// which is what openssl would otherwise fail on at the worst moment -- on a
// bank's server, verifying a real release.
func TestGetReleasePEMHeaderIsRight(t *testing.T) {
	b, err := os.ReadFile("../../scripts/get-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	const header = "MCowBQYDK2VwAyEA"
	if !strings.Contains(string(b), header) {
		t.Fatalf("scripts/get-release.sh no longer uses the Ed25519 SPKI header %q", header)
	}
	for _, k := range releaseKeys {
		pub := mustPub(t, k)
		if len(pub) != ed25519.PublicKeySize {
			t.Fatalf("pinned key %q is %d bytes, not %d: the script's PEM would be malformed", k, len(pub), ed25519.PublicKeySize)
		}
		// Base64 of the 12-byte header is exactly 16 characters with no
		// padding, which is the only reason gluing the two strings works.
		if len(header) != 16 {
			t.Fatalf("the header is %d characters: it no longer aligns with the key's base64", len(header))
		}
	}
}

func mustPub(t *testing.T, k string) ed25519.PublicKey {
	t.Helper()
	pub, err := manifest.ParsePublic(k)
	if err != nil {
		t.Fatalf("bad key %q: %v", k, err)
	}
	return pub
}
