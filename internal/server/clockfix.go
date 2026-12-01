package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"offpatch/internal/pki"
	"offpatch/internal/store"
)

// Clock problems fixed by the server itself (bank, 1 Dec 2026: a server
// whose clock was hours ahead issued a CA, a server certificate and endpoint
// certificates that all started in the future, so nothing could connect once
// the clock was corrected).

// clientCertFutureTolerance: an endpoint certificate signed by this server's
// CA may start up to this far in the future (it was issued while the
// server's clock was ahead). Only this CA can issue such a certificate, so
// accepting it early adds no risk; expired certificates are still refused.
const clientCertFutureTolerance = 48 * time.Hour

// clockSynchronized reports whether the system clock is synchronized to a
// time source (systemd-timesyncd's flag file, else timedatectl). pmserver
// cannot read the kernel clock state itself (the unit's ProtectClock blocks
// adjtimex), and never changes the clock.
var clockSynchronized = func() bool {
	if _, err := os.Stat("/run/systemd/timesync/synchronized"); err == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

// caInUse tells whether endpoints already depend on the CA: one has
// connected with it (store.MetaCAInUse, recorded on every start's first mTLS
// request), or holds a client certificate issued after the CA was created
// (an endpoint enrolled or renewed under it). Either way it is never
// replaced: a wrong time source (behind) would otherwise make a good CA look
// future-dated and cut every endpoint off.
func caInUse(st *store.Store) func(*x509.Certificate) (bool, string) {
	return func(ca *x509.Certificate) (bool, string) {
		ctx := context.Background()
		fp, err := st.GetMeta(ctx, store.MetaCAInUse)
		if err != nil {
			return true, "could not read which CA endpoints use: " + err.Error()
		}
		if fp == pki.Fingerprint(ca) {
			return true, "endpoints have connected with it"
		}
		// The CA was issued an hour after its NotBefore (by the clock then).
		n, err := st.EndpointCertsIssuedSince(ctx, ca.NotBefore.Add(time.Hour-certFutureSlack), pki.ClientValidity)
		if err != nil {
			return true, "could not check endpoint certificates: " + err.Error()
		}
		if n > 0 {
			return true, fmt.Sprintf("%d endpoint(s) hold certificates issued under it", n)
		}
		return false, ""
	}
}

// replaceFutureCA replaces an internal CA that starts in the future, only
// when the clock is synchronized AND nothing depends on it (inUse): then no
// endpoint or browser with a correct clock has ever accepted it. The old
// files go to <pki dir>/future-dated-<time>/ (pmserver may write only inside
// its PKI directory); a partial failure puts them back. Endpoints enroll
// again with the console's enrollment command, which notices the new CA
// (pmagent same-ca). Returns whether it replaced it.
func replaceFutureCA(dir string, now time.Time, log *slog.Logger, inUse func(*x509.Certificate) (bool, string)) (bool, error) {
	ca, err := pki.LoadCACert(dir)
	if err != nil || !now.Add(certFutureSlack).Before(ca.NotBefore) {
		return false, nil
	}
	if !clockSynchronized() {
		log.Warn("the internal CA starts in the future, but the clock is not synchronized: not replacing it", "ca_valid_from", ca.NotBefore.UTC())
		return false, nil
	}
	if used, why := inUse(ca); used {
		log.Warn("the internal CA starts in the future, but it is in use: not replacing it (check the clock and its time source)", "ca_valid_from", ca.NotBefore.UTC(), "why", why)
		return false, nil
	}
	var hosts []string
	if c, err := pki.LoadServerCert(dir); err == nil {
		hosts = append(hosts, c.DNSNames...)
		for _, ip := range c.IPAddresses {
			hosts = append(hosts, ip.String())
		}
	}
	for _, h := range pki.HostIPs() {
		if !containsFold(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	aside := filepath.Join(dir, "future-dated-"+now.UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(aside, 0o700); err != nil {
		return false, err
	}
	files := []string{pki.CAFile, pki.CAKeyFile, pki.ServerCert, pki.ServerKey}
	var moved []string
	restore := func() {
		for _, f := range files {
			os.Remove(filepath.Join(dir, f)) // anything the failed attempt wrote
		}
		for _, f := range moved {
			os.Rename(filepath.Join(aside, f), filepath.Join(dir, f))
		}
	}
	for _, f := range files {
		err := os.Rename(filepath.Join(dir, f), filepath.Join(aside, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			restore()
			return false, fmt.Errorf("move %s aside: %w", f, err)
		}
		moved = append(moved, f)
	}
	if err := pki.Init(dir, hosts); err != nil {
		restore()
		return false, fmt.Errorf("create a new CA: %w", err)
	}
	// Readable like the installer leaves it (the unit's UMask=0077 makes it 0600).
	os.Chmod(filepath.Join(dir, pki.CAFile), 0o644)
	log.Warn("the internal CA started in the future (created while the clock was ahead) and nothing used it: replaced; endpoints enroll again with the enrollment command",
		"old_ca_valid_from", ca.NotBefore.UTC(), "old_files", aside)
	return true, nil
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// verifyClientCert checks an endpoint's certificate chain against the
// internal CA, accepting one that starts in the future by up to
// clientCertFutureTolerance (issued while the server's clock was ahead).
func (s *Server) verifyClientCert(raw [][]byte) error {
	if s.ca == nil || len(raw) == 0 {
		return errors.New("no client certificate")
	}
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, b := range raw[1:] {
		if c, err := x509.ParseCertificate(b); err == nil {
			inter.AddCert(c)
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.ca.Cert)
	at := time.Now()
	if at.Before(leaf.NotBefore) && leaf.NotBefore.Sub(at) <= clientCertFutureTolerance {
		at = leaf.NotBefore.Add(time.Second)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}
