package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"

	"offpatch/internal/acquire/authenticode"
	"offpatch/internal/peimage"
)

// checkAgentExe: a signed pmagent.exe -- the bank's, signed on-premises with
// its own code-signing certificate, or the vendor's, signed with the
// company's EV certificate (.github/workflows/sign-agent.yml) -- is offered
// to the PCs only when it is exactly the program that was built, only signed.
//
// With -roots, -publisher or -timestamped it also checks the signature
// itself, as scripts/dist.sh does before it packs the vendor-signed agent:
// it must verify to a trusted root (the system's, the embedded Authenticode
// roots and the PEM file given), name the expected publisher and carry a
// verified timestamp, so the signature stays valid after the certificate
// expires.
func checkAgentExe(args []string) error {
	fs := flag.NewFlagSet("check-agent-exe", flag.ExitOnError)
	built := fs.String("built", "", "pmagent.exe as built for this release")
	signed := fs.String("signed", "", "the same pmagent.exe, signed")
	var o agentCheck
	fs.StringVar(&o.rootsPEM, "roots", "", "also verify the signature, trusting these root certificates (PEM) besides the system's")
	fs.BoolVar(&o.vendor, "vendor", false, "also verify the signature, trusting the embedded company EV code-signing root (no PEM file needed)")
	fs.StringVar(&o.publisher, "publisher", "", "also require this signer organization (or common name)")
	fs.BoolVar(&o.timestamped, "timestamped", false, "also require a verified timestamp")
	fs.Parse(args)
	if *built == "" || *signed == "" {
		return fmt.Errorf("usage: pmserver check-agent-exe -built pmagent.exe -signed pmagent-signed.exe [-roots root.pem] [-publisher NAME] [-timestamped]")
	}
	a, err := os.ReadFile(*built)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*signed)
	if err != nil {
		return err
	}
	msg, err := o.check(a, b)
	if err != nil {
		return fmt.Errorf("%s: %w", *signed, err)
	}
	fmt.Println(msg)
	return nil
}

// agentCheck holds the optional signature checks of check-agent-exe.
type agentCheck struct {
	rootsPEM    string
	vendor      bool
	publisher   string
	timestamped bool
	roots       *x509.CertPool // tests: instead of rootsPEM and the system's
}

func (o agentCheck) verifies() bool {
	return o.rootsPEM != "" || o.vendor || o.publisher != "" || o.timestamped || o.roots != nil
}

// check proves signed is built's program, only signed, and (when asked)
// that its signature verifies; it returns the line check-agent-exe prints.
func (o agentCheck) check(built, signed []byte) (string, error) {
	if err := peimage.SameProgram(built, signed); err != nil {
		return "", err
	}
	if !o.verifies() {
		who := peimage.Signer(signed)
		if who == "" {
			who = "(signer not readable)"
		}
		return "same program as the built pmagent.exe, signed by " + who, nil
	}
	roots := o.roots
	if roots == nil {
		var err error
		switch {
		case o.vendor:
			roots, err = authenticode.AgentVendorRoots()
		case o.rootsPEM != "":
			roots, err = authenticode.RootsWithPEM(o.rootsPEM)
		default:
			roots, err = authenticode.DefaultRoots()
		}
		if err != nil {
			return "", fmt.Errorf("trust anchors: %w", err)
		}
	}
	res, err := authenticode.Verify(bytes.NewReader(signed), int64(len(signed)), authenticode.Options{Roots: roots})
	if err != nil {
		return "", fmt.Errorf("the signature does not verify: %w", err)
	}
	if o.publisher != "" && res.Organization != o.publisher && res.Signer != o.publisher {
		return "", fmt.Errorf("signed by %q (organization %q), not by %q", res.Signer, res.Organization, o.publisher)
	}
	if o.timestamped && res.SignedAt.IsZero() {
		return "", errors.New("the signature has no verified timestamp: it would stop being valid when the certificate expires")
	}
	when := "not timestamped"
	if !res.SignedAt.IsZero() {
		when = "timestamped " + res.SignedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	return fmt.Sprintf("same program as the built pmagent.exe, signed by %s (certificate SHA-256 %s, issued by %s), signature valid, %s",
		res.Subject, res.Thumbprint, res.Issuer, when), nil
}
