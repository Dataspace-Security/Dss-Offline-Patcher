package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"offpatch/internal/acquire/authenticode"
	"offpatch/internal/peimage"
	"offpatch/internal/pki"
	"offpatch/internal/server"
	"offpatch/internal/store"
	"offpatch/internal/upgrade"
)

// agentVendorPublisher is the organization on the company's EV code-signing
// certificate; the released pmagent.exe is signed by it (scripts/dist.sh,
// AGENT_PUBLISHER).
const agentVendorPublisher = "DATASPACE SECURITY PRIVATE LIMITED"

// errPreflightFailed: at least one check failed (exit status 2).
var errPreflightFailed = errors.New("preflight: checks failed")

const (
	diskReserve  = 512 << 20
	binDirNeeded = 300 << 20
)

// preflightCmd is "pmserver preflight": the upgrade helper runs it from the
// NEW release before installing (-phase before) and from the installed
// binary afterwards (-phase after). It checks this server's settings,
// certificates and disk, then migrates and checks a COPY of the database
// with this binary's code: integrity, every migration, the audit chain and
// the reads the console makes. The live data is only read.
func preflightCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("preflight", flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/offpatch/pmserver.json", "server config")
	work := fs.String("work", "", "empty directory for the database copy (removed afterwards)")
	asJSON := fs.Bool("json", false, "print the report as JSON (for the upgrade helper)")
	phase := fs.String("phase", "before", "before | after (only labels the checks)")
	binDir := fs.String("bin-dir", "", "directory the binaries are installed in, for the disk check (default: none)")
	fs.Parse(args)
	if *work == "" {
		return errors.New("-work is required")
	}
	if *phase != "before" && *phase != "after" {
		return errors.New("-phase must be before or after")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	rep := runPreflight(ctx, *cfgPath, *work, *phase, *binDir)
	if *asJSON {
		if err := json.NewEncoder(out).Encode(rep); err != nil {
			return err
		}
	} else {
		for _, c := range rep.Checks {
			fmt.Fprintf(out, "%-4s  %-34s %s\n", c.Result, c.Name, c.Detail)
		}
	}
	if upgrade.Failed(rep.Checks) > 0 {
		return errPreflightFailed
	}
	return nil
}

type preflight struct {
	phase  string
	checks []upgrade.Check
}

func (p *preflight) add(name, result, detail string) {
	p.checks = append(p.checks, upgrade.Check{Phase: p.phase, Name: name, Result: result, Detail: detail})
}

func (p *preflight) errf(name string, err error) { p.add(name, upgrade.CheckFail, err.Error()) }

func runPreflight(ctx context.Context, cfgPath, work, phase, binDir string) upgrade.PreflightReport {
	p := &preflight{phase: phase}
	p.checksInto(ctx, cfgPath, work, binDir)
	return upgrade.PreflightReport{Version: server.Version, Checks: p.checks}
}

func (p *preflight) checksInto(ctx context.Context, cfgPath, work, binDir string) {
	cfg, err := server.LoadConfig(cfgPath)
	if err == nil {
		_, err = cfg.IntakeConfig()
	}
	if err != nil {
		p.errf("Settings (pmserver.json)", err)
		return
	}
	p.add("Settings (pmserver.json)", upgrade.CheckOK, "read by "+server.Version)
	p.certificates(cfg)
	p.agentSignature(cfg)

	live := filepath.Join(cfg.DataDir, "pm.db")
	st, err := os.Stat(live)
	if err != nil {
		p.errf("Database", err)
		return
	}
	p.disk("Disk space (data)", cfg.DataDir, 3*st.Size()+diskReserve)
	if binDir != "" {
		p.disk("Disk space (programs)", binDir, binDirNeeded)
	}

	if err := os.MkdirAll(work, 0o700); err != nil {
		p.errf("Database copy", err)
		return
	}
	defer os.RemoveAll(work)
	cp := filepath.Join(work, "pm.db")
	os.Remove(cp)
	t0 := time.Now()
	if err := store.CopyDatabase(ctx, live, cp); err != nil {
		p.errf("Database copy", err)
		return
	}
	p.add("Database copy", upgrade.CheckOK, fmt.Sprintf("%s copied in %s (the live database is not changed)", byteSize(st.Size()), time.Since(t0).Round(time.Millisecond)))
	p.integrity(ctx, "Database integrity (before migrations)", cp)

	before, err := store.SchemaObjects(ctx, cp)
	if err != nil {
		p.errf("Migrations", err)
		return
	}
	db, err := store.Open(cp)
	if err != nil {
		p.errf("Migrations", err)
		return
	}
	defer db.Close()
	after, err := store.SchemaObjects(ctx, cp)
	if err != nil {
		p.errf("Migrations", err)
		return
	}
	changed := 0
	for k, v := range after {
		if before[k] != v {
			changed++
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok {
			changed++
		}
	}
	if changed == 0 {
		p.add("Migrations", upgrade.CheckOK, "schema already up to date for "+server.Version)
	} else {
		p.add("Migrations", upgrade.CheckOK, fmt.Sprintf("%d schema changes applied by %s (tables, columns, indexes, triggers)", changed, server.Version))
	}
	p.integrity(ctx, "Database integrity (after migrations)", cp)

	if res, err := db.VerifyAudit(ctx); err != nil {
		p.errf("Audit chain", err)
	} else if !res.OK {
		p.add("Audit chain", upgrade.CheckFail, fmt.Sprintf("broken at event %d: %s", res.FirstBadSeq, res.Error))
	} else {
		p.add("Audit chain", upgrade.CheckOK, fmt.Sprintf("%d events, hash chain intact", res.Count))
	}
	p.reads(ctx, db, cfg)
}

func (p *preflight) integrity(ctx context.Context, name, path string) {
	probs, fk, err := store.IntegrityCheck(ctx, path)
	switch {
	case err != nil:
		p.errf(name, err)
	case len(probs) > 0:
		d := probs[0]
		if len(probs) > 1 {
			d += fmt.Sprintf(" (and %d more)", len(probs)-1)
		}
		p.add(name, upgrade.CheckFail, d)
	case fk > 0:
		p.add(name, upgrade.CheckWarn, fmt.Sprintf("file sound; %d rows reference records that no longer exist (foreign_key_check)", fk))
	default:
		p.add(name, upgrade.CheckOK, "integrity_check ok, foreign_key_check ok")
	}
}

// reads runs what the console and agents read, with this binary's queries,
// against the migrated copy.
func (p *preflight) reads(ctx context.Context, db *store.Store, cfg *server.Config) {
	th := store.Thresholds{OfflineAfter: cfg.OfflineAfter.Duration, StaleAfter: cfg.StaleInventoryAfter.Duration, LostAfterInstall: cfg.LostAfterInstall.Duration}
	type read struct {
		what string
		fn   func() (int, error)
	}
	n := func(l int, err error) (int, error) { return l, err }
	reads := []read{
		{"overview", func() (int, error) { _, err := db.Summary(ctx, th); return -1, err }},
		{"endpoints", func() (int, error) { l, err := db.ListEndpoints(ctx, th); return n(len(l), err) }},
		{"packages", func() (int, error) { l, err := db.ListPackages(ctx, ""); return n(len(l), err) }},
		{"deployments", func() (int, error) { l, err := db.ListDeployments(ctx); return n(len(l), err) }},
		{"users", func() (int, error) { l, err := db.ListUsers(ctx); return n(len(l), err) }},
		{"bundles", func() (int, error) { l, err := db.ListBundles(ctx); return n(len(l), err) }},
		{"alerts", func() (int, error) { l, err := db.ListAlerts(ctx, false); return n(len(l), err) }},
		{"maintenance windows", func() (int, error) { l, err := db.ListWindows(ctx); return n(len(l), err) }},
		{"exceptions", func() (int, error) { l, err := db.ListExceptions(ctx); return n(len(l), err) }},
		{"acquisition requests", func() (int, error) { l, err := db.ListAcqRequests(ctx, 50); return n(len(l), err) }},
		{"audit log", func() (int, error) { l, err := db.ListAudit(ctx, store.AuditQuery{Limit: 50}); return n(len(l), err) }},
		{"deployment targets", func() (int, error) { _, err := db.FleetTargets(ctx); return -1, err }},
	}
	var failed []string
	summary := ""
	for _, r := range reads {
		c, err := r.fn()
		if err != nil {
			failed = append(failed, r.what+": "+err.Error())
			continue
		}
		if c >= 0 && (r.what == "endpoints" || r.what == "packages" || r.what == "deployments" || r.what == "users") {
			if summary != "" {
				summary += ", "
			}
			summary += fmt.Sprintf("%d %s", c, r.what)
		}
	}
	if len(failed) > 0 {
		d := failed[0]
		if len(failed) > 1 {
			d += fmt.Sprintf(" (and %d more)", len(failed)-1)
		}
		p.add("Data reads", upgrade.CheckFail, d)
		return
	}
	p.add("Data reads", upgrade.CheckOK, fmt.Sprintf("%d checks passed (%s)", len(reads), summary))
}

func (p *preflight) certificates(cfg *server.Config) {
	const name = "Certificates"
	if cfg.InsecureHTTP {
		p.add(name, upgrade.CheckOK, "lab mode (insecure_http): no TLS certificates")
		return
	}
	files := []string{cfg.TLSCert}
	if cfg.PKIDir != "" {
		files = append(files, filepath.Join(cfg.PKIDir, pki.CAFile))
	}
	result, detail := upgrade.CheckOK, ""
	for _, f := range files {
		if f == "" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			p.errf(name, err)
			return
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			p.add(name, upgrade.CheckFail, filepath.Base(f)+": not a PEM certificate")
			return
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			p.add(name, upgrade.CheckFail, filepath.Base(f)+": "+err.Error())
			return
		}
		left := time.Until(c.NotAfter)
		if detail != "" {
			detail += "; "
		}
		switch {
		case left <= 0:
			result = upgrade.CheckWarn
			detail += filepath.Base(f) + " expired " + c.NotAfter.UTC().Format("2006-01-02") + " (the server reissues it at start)"
		case left < 14*24*time.Hour:
			result = upgrade.CheckWarn
			detail += fmt.Sprintf("%s expires in %d days (the server renews it)", filepath.Base(f), int(left.Hours()/24))
		default:
			detail += fmt.Sprintf("%s valid until %s", filepath.Base(f), c.NotAfter.UTC().Format("2006-01-02"))
		}
	}
	p.add(name, result, detail)
}

// agentSignature checks the Windows agent this server hands to the PCs
// (agent-dist/pmagent.exe): is it signed, by whom, and does the signature
// verify to a trusted root. It never fails the upgrade -- an air-gapped bank
// may run a self-signed or unsigned agent on purpose -- but it warns loudly,
// because an agent that is not trusted by a publicly-known publisher is what
// endpoint antivirus (e.g. Trend Micro) blocks.
func (p *preflight) agentSignature(cfg *server.Config) {
	const name = "Windows agent signature"
	path := filepath.Join(cfg.DataDir, "agent-dist", "pmagent.exe")
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			p.add(name, upgrade.CheckWarn, "pmagent.exe is not staged in agent-dist; Windows PCs cannot download the agent")
			return
		}
		p.errf(name, err)
		return
	}
	roots, err := authenticode.AgentVendorRoots()
	if err != nil {
		p.errf(name, err)
		return
	}
	res, err := authenticode.VerifyFile(path, authenticode.Options{Roots: roots})
	if err == nil {
		when := "no verified timestamp (the signature stops being valid when the certificate expires)"
		if !res.SignedAt.IsZero() {
			when = "timestamped " + res.SignedAt.UTC().Format("2006-01-02")
		}
		who := res.Organization
		if who == "" {
			who = res.Signer
		}
		if res.Organization == agentVendorPublisher {
			p.add(name, upgrade.CheckOK, fmt.Sprintf("EV-signed by %s (issued by %s), signature verifies, %s", who, res.Issuer, when))
		} else {
			p.add(name, upgrade.CheckOK, fmt.Sprintf("signed by %s (issued by %s), signature verifies to a trusted root, %s", who, res.Issuer, when))
		}
		return
	}
	// The signature does not verify to a trusted root. Say who signed it, if
	// anyone, so an operator can tell a self-signed server agent (fine when the
	// bank trusts that certificate by Group Policy) from an unsigned one.
	signer := ""
	if b, rerr := os.ReadFile(path); rerr == nil {
		signer = peimage.Signer(b)
	}
	if signer != "" {
		p.add(name, upgrade.CheckWarn, fmt.Sprintf("signed by %q but the signature does not verify to a publicly-trusted root (self-signed, or trusted only by your own policy): endpoint antivirus may block it unless that certificate is trusted on the PCs (%v)", signer, err))
		return
	}
	p.add(name, upgrade.CheckWarn, "unsigned: endpoint antivirus may block an agent that runs as SYSTEM and installs updates; serve a signed pmagent.exe (vendor EV build, or sign it on-premises)")
}

func (p *preflight) disk(name, dir string, need int64) {
	free, err := diskFree(dir)
	switch {
	case err != nil:
		p.add(name, upgrade.CheckWarn, "could not measure free space: "+err.Error())
	case free < need:
		p.add(name, upgrade.CheckFail, fmt.Sprintf("%s free on %s, %s needed (backup and database copy): free space first", byteSize(free), dir, byteSize(need)))
	default:
		p.add(name, upgrade.CheckOK, fmt.Sprintf("%s free on %s (%s needed)", byteSize(free), dir, byteSize(need)))
	}
}

func byteSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
