package agent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// explainCertTime adds what a certificate time error means: "x509:
// certificate has expired or is not yet valid" was all an endpoint showed
// when the management server's clock was hours ahead (its certificate then
// starts in the future). The server's certificates start one hour before the
// server's clock at issue time, so the gap is about NotBefore + 1 h - now.
// Other errors are returned unchanged.
func explainCertTime(err error, now time.Time) error {
	var ce x509.CertificateInvalidError
	if err == nil || !errors.As(err, &ce) || ce.Reason != x509.Expired || ce.Cert == nil {
		return err
	}
	switch {
	case now.Before(ce.Cert.NotBefore) && ce.Cert.IsCA:
		return fmt.Errorf("%w\n  The server's certificate authority (CA) starts at %s, later than this computer's clock (%s): it was created while "+
			"the management server's clock was about %s ahead (or this computer's clock is behind). Run the installer on the server again: "+
			"with its clock synchronized it replaces this CA by itself. Then run this enrollment command again", err,
			ce.Cert.NotBefore.UTC().Format("2006-01-02 15:04 UTC"), now.UTC().Format("2006-01-02 15:04 UTC"), fmtGap(ce.Cert.NotBefore.Add(time.Hour).Sub(now)))
	case now.Before(ce.Cert.NotBefore):
		return fmt.Errorf("%w\n  The server's certificate starts at %s, later than this computer's clock (%s): the management server's clock "+
			"is about %s ahead (or this computer's clock is behind). Fix the server's clock (installer: --ntp-server, or --timezone with "+
			"--set-time; it also reissues the certificate), then try again", err,
			ce.Cert.NotBefore.UTC().Format("2006-01-02 15:04 UTC"), now.UTC().Format("2006-01-02 15:04 UTC"), fmtGap(ce.Cert.NotBefore.Add(time.Hour).Sub(now)))
	case now.After(ce.Cert.NotAfter):
		return fmt.Errorf("%w\n  The server's certificate expired at %s by this computer's clock (%s): either it really expired "+
			"(on the server: pmserver reissue-server-cert, then restart) or this computer's clock is ahead", err,
			ce.Cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), now.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return err
}

// fmtGap: "5 h 30 min", "7 min".
func fmtGap(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	if m < 0 {
		m = -m
	}
	if m < 60 {
		return fmt.Sprintf("%d min", m)
	}
	if m%60 == 0 {
		return fmt.Sprintf("%d h", m/60)
	}
	return fmt.Sprintf("%d h %d min", m/60, m%60)
}
