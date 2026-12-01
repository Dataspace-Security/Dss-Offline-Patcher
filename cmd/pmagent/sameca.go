package main

import (
	"bytes"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"offpatch/internal/agent"
)

// Exit codes of `pmagent same-ca`, read by the enrollment scripts.
const (
	exitSameCA      = 0
	exitDifferentCA = 10 // re-enroll: the server has a new CA
	exitUnknownCA   = 2  // cannot tell (no state, no pinned CA): keep the enrollment
)

// sameCA compares the CA this computer pinned at enrollment with the
// server's current CA (-ca). After the server's CA is replaced (e.g. one
// created while its clock was ahead) every connection fails; the enrollment
// command uses this to enroll the computer again by itself instead of
// keeping the old identity.
func sameCA(args []string) int {
	fs := flag.NewFlagSet("same-ca", flag.ExitOnError)
	dir := fs.String("state-dir", defaultStateDir(), "agent state directory")
	ca := fs.String("ca", "", "the server's current CA certificate (PEM)")
	fs.Parse(args)
	st, err := agent.LoadState(*dir)
	if err != nil || st.CAFile == "" || *ca == "" {
		return exitUnknownCA
	}
	pinned, err := os.ReadFile(filepath.Join(*dir, st.CAFile))
	if err != nil {
		return exitUnknownCA
	}
	current, err := os.ReadFile(*ca)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitUnknownCA
	}
	a, b := certDERs(pinned), certDERs(current)
	if len(a) == 0 || len(b) == 0 {
		return exitUnknownCA
	}
	if len(a) != len(b) {
		return exitDifferentCA
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return exitDifferentCA
		}
	}
	return exitSameCA
}

// certDERs: the certificates in a PEM file, whatever its line endings.
func certDERs(b []byte) [][]byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	var out [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if blk.Type == "CERTIFICATE" {
			out = append(out, blk.Bytes)
		}
	}
}
