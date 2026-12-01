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

// replaceFutureCA replaces an internal CA that starts in the future, once
// the clock is synchronized: then no endpoint or browser with a correct
// clock has ever accepted it, and nothing can depend on it. The old files go
// to <pki dir>/future-dated-<time>/ (pmserver may write only inside its PKI
// directory). Endpoints enroll again with the console's enrollment command,
// which notices the new CA (pmagent same-ca). Returns whether it replaced it.
func replaceFutureCA(dir string, now time.Time, log *slog.Logger) (bool, error) {
	ca, err := pki.LoadCACert(dir)
	if err != nil || !now.Add(certFutureSlack).Before(ca.NotBefore) {
		return false, nil
	}
	if !clockSynchronized() {
		log.Warn("the internal CA starts in the future, but the clock is not synchronized: not replacing it", "ca_valid_from", ca.NotBefore.UTC())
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
	for _, f := range []string{pki.CAFile, pki.CAKeyFile, pki.ServerCert, pki.ServerKey} {
		if err := os.Rename(filepath.Join(dir, f), filepath.Join(aside, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("move %s aside: %w", f, err)
		}
	}
	if err := pki.Init(dir, hosts); err != nil {
		for _, f := range []string{pki.CAFile, pki.CAKeyFile, pki.ServerCert, pki.ServerKey} {
			os.Rename(filepath.Join(aside, f), filepath.Join(dir, f)) // put the old ones back
		}
		return false, fmt.Errorf("create a new CA: %w", err)
	}
	log.Warn("the internal CA started in the future (created while the clock was ahead) and was replaced; endpoints enroll again with the enrollment command",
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
