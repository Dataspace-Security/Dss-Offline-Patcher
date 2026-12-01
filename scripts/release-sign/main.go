// release-sign signs a release's offpatch-<version>.SHA256SUMS for the
// console's one-click upgrade (internal/upgrade): it writes FILE.sig, the
// base64 Ed25519 signature over the exact file bytes. The key must be one of
// the release keys pinned in internal/upgrade, so a release is never signed
// with a key servers would refuse.
//
//	go run ./scripts/release-sign -key ~/.config/offpatch/release-signing.key dist/offpatch-0.10.25.SHA256SUMS
package main

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"

	"offpatch/internal/manifest"
	"offpatch/internal/upgrade"
)

func main() {
	key := flag.String("key", "", "release signing key (pmctl keygen format)")
	flag.Parse()
	if *key == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: release-sign -key KEY offpatch-<version>.SHA256SUMS")
		os.Exit(2)
	}
	if err := run(*key, flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, "release-sign:", err)
		os.Exit(1)
	}
}

func run(keyPath, file string) error {
	priv, err := manifest.LoadPrivate(keyPath)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	pinned := false
	for _, k := range upgrade.ReleaseKeys() {
		pinned = pinned || bytes.Equal(k, pub)
	}
	if !pinned {
		return fmt.Errorf("%s (%s) is not a release key pinned in internal/upgrade: servers would refuse this release", keyPath, manifest.KeyID(pub))
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	sig := manifest.Sign(priv, b)
	if err := manifest.Verify(pub, b, sig); err != nil {
		return err
	}
	if err := os.WriteFile(file+".sig", []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s.sig (%s)\n", file, manifest.KeyID(pub))
	return nil
}
