package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"offpatch/internal/acquire/authenticode"
	"offpatch/internal/codesign"
	"offpatch/internal/peimage"
)

// exitAlreadySigned: sign-agent left an already signed pmagent.exe as it is.
const exitAlreadySigned = 3

// agentSigningKeyCmd is "pmserver agent-signing-key": create this server's
// code-signing certificate for pmagent.exe once (install-ubuntu.sh
// --sign-agent, as root), or show the existing one.
func agentSigningKeyCmd(args []string) error {
	fs := flag.NewFlagSet("agent-signing-key", flag.ExitOnError)
	dir := fs.String("dir", "/etc/offpatch/codesign", "folder for the key (root only) and certificate")
	name := fs.String("name", "", "certificate name shown as the publisher, e.g. \"DSS Patcher Agent (pm.bank.local)\"")
	org := fs.String("org", "DSS Patcher on-premises signing", "organization in the certificate")
	fs.Parse(args)
	id, err := codesign.Load(*dir)
	created := false
	if errors.Is(err, os.ErrNotExist) {
		if *name == "" {
			return errors.New("-name is required to create the certificate")
		}
		id, err = codesign.Create(*dir, *name, *org, time.Now())
		created = true
	}
	if err != nil {
		return err
	}
	state := "existing"
	if created {
		state = "created"
	}
	fmt.Printf("certificate:  %s (%s)\n", filepath.Join(*dir, codesign.CERFile), state)
	fmt.Printf("publisher:    %s\n", id.Cert.Subject.CommonName)
	fmt.Printf("thumbprint:   %s\n", id.Thumbprint())
	fmt.Printf("valid until:  %s\n", id.Cert.NotAfter.UTC().Format("2006-01-02"))
	return nil
}

// signAgentCmd is "pmserver sign-agent": sign pmagent.exe with this server's
// certificate, then prove the result verifies with it and is exactly the
// same program. An already signed file (the vendor's or the bank's
// signature) is left as it is (exit code 3).
func signAgentCmd(args []string) error {
	fs := flag.NewFlagSet("sign-agent", flag.ExitOnError)
	dir := fs.String("dir", "/etc/offpatch/codesign", "folder of the signing key and certificate")
	in := fs.String("in", "", "pmagent.exe to sign")
	out := fs.String("out", "", "signed copy to write")
	program := fs.String("program", "DSS Patcher Agent", "program name in the signature (shown by Windows)")
	fs.Parse(args)
	if *in == "" || *out == "" {
		return errors.New("usage: pmserver sign-agent -dir DIR -in pmagent.exe -out pmagent-signed.exe")
	}
	id, err := codesign.Load(*dir)
	if err != nil {
		return fmt.Errorf("signing key: %w (create it with pmserver agent-signing-key)", err)
	}
	exe, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	signed, err := codesign.SignPE(exe, id, *program)
	if errors.Is(err, codesign.ErrAlreadySigned) {
		fmt.Printf("%s is already signed by %s: kept as it is\n", *in, peimage.Signer(exe))
		os.Exit(exitAlreadySigned)
	}
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(id.Cert)
	if _, err := authenticode.Verify(bytes.NewReader(signed), int64(len(signed)), authenticode.Options{Roots: roots}); err != nil {
		return fmt.Errorf("the signed file does not verify (not written): %w", err)
	}
	if err := peimage.SameProgram(exe, signed); err != nil {
		return fmt.Errorf("the signed file is not the same program (not written): %w", err)
	}
	if err := os.WriteFile(*out, signed, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s by %s (thumbprint %s)\n", filepath.Base(*out), id.Cert.Subject.CommonName, id.Thumbprint())
	return nil
}
