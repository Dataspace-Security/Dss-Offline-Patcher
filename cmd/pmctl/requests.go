package main

// Acquisition requests in pmctl auto: files exported from the console's
// Updates page and carried here on approved media (see internal/acqrequest).
// Each requested winget app is resolved from its winget manifest, the MSI
// for every requested architecture is downloaded over HTTPS and checked
// against the manifest's InstallerSha256; each requested KB goes through the
// Microsoft Update Catalog like pmctl fetch. Everything lands in the same
// signed bundle as the rest of the run, in quarantine on the isolated side.
//
// A request is explicit: its items are fetched and sent again even if
// state.json says an earlier run (or the regular feeds) sent them, e.g. so
// a package rejected on the isolated side can be imported again. Only the
// items this very request already got sent (st.RequestSent, when a request
// with a failed item is retried) are not sent twice.
//
// Items offpatch cannot package (no MSI installer, no product code, not in
// the winget repository, KB not in the catalog) are warnings, not failures:
// retrying will not help. A request whose items all succeeded or were warned
// about moves to <requests>/done after the run; one with failures stays and
// is retried. Files that are not valid requests move to <requests>/rejected.
// Every item's outcome goes into the status report (see itemresults.go).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"offpatch/internal/acqpolicy"
	"offpatch/internal/acqrequest"
	"offpatch/internal/acqstatus"
	"offpatch/internal/acquire"
	"offpatch/internal/manifest"
)

// readMSICode reads ProductCode from a downloaded .msi when the winget
// manifest does not state it (pure Go, any OS); overridable in tests.
var readMSICode = msiProductCode

var (
	// The manifest's rule for an msi package_name (Apps & features display name).
	displayNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .+_()-]{0,127}$`)
	unsafeIDChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	versionInName = regexp.MustCompile(`\d+\.\d+`)
)

type loadedRequest struct {
	path  string
	req   *acqrequest.Request
	ids   []string // package ids this request asked for
	items []requestItem
}

type requestRun struct {
	ctx       context.Context
	c         *autoConfig
	hc        *http.Client
	downloads string
	spec      string
	st        autoState
	dry       bool
	rep       *autoReport
	fail      func(id string, err error)
	added     func(id string)
	outcomes  map[string]itemOutcome // package id → result of this run's attempt
	cat       *acquire.Catalog
	pins      *signerPins // installer signer pins (signerpin.go)
	ms        *acquire.MSRC

	// notes: package id → what the console should know about a package
	// fetched this run (its winget dependencies), shown as the item's
	// reason (acqstatus.ItemResult.Reason).
	notes map[string]string
}

// processRequests handles every *.json request in dir and returns the
// valid ones (archived by archiveRequests after the run).
func processRequests(r *requestRun, dir string) []*loadedRequest {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		r.rep.Warnings = append(r.rep.Warnings, "acquisition requests: "+err.Error())
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		r.rep.Warnings = append(r.rep.Warnings, "acquisition requests: "+err.Error())
		return nil
	}
	var out []*loadedRequest
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") || isControlFile(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		req, err := readRequest(p)
		if err != nil {
			r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf("acquisition request %s rejected: %v", e.Name(), err))
			if !r.dry {
				moveInto(p, filepath.Join(dir, "rejected"))
			}
			continue
		}
		lr := &loadedRequest{path: p, req: req}
		recordRequested(r.st, req)
		r.one(lr)
		out = append(out, lr)
	}
	return out
}

func readRequest(p string) (*acqrequest.Request, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return acqrequest.Parse(f)
}

func (r *requestRun) one(lr *loadedRequest) {
	req := lr.req
	var warned []string
	part := func(arch, id string, fetch func() error) itemPart {
		lr.ids = append(lr.ids, id)
		p := itemPart{arch: arch, id: id}
		if b, sent := r.st.RequestSent[req.RequestID][id]; sent {
			if _, done := r.st.Done[id]; done {
				r.rep.Skipped++
				p.out = itemOutcome{result: acqstatus.ItemAlreadySent, reason: "sent for this request in bundle " + b}
				return p
			}
		}
		if o, ok := r.outcomes[id]; ok {
			p.out = o // another request of this run, or a prerequisite
			return p
		}
		p.out = r.attempt(req.RequestID, id, fetch)
		r.outcomes[id] = p.out
		if p.out.result == acqstatus.ItemUnsupported {
			warned = append(warned, id)
		}
		return p
	}
	for _, a := range req.Apps {
		it := requestItem{kind: "app", key: a.WingetID, version: a.Version}
		for _, arch := range a.Architectures {
			a, arch := a, arch
			it.parts = append(it.parts, part(arch, wingetPackageID(a.WingetID, a.Version, arch), func() error { return r.fetchWinget(a, arch) }))
		}
		lr.items = append(lr.items, it)
	}
	for _, k := range req.KBs {
		k := k
		lr.items = append(lr.items, requestItem{kind: "kb", key: k.KB, version: k.Arch,
			parts: []itemPart{part(k.Arch, k.KB+"-"+k.Arch, func() error { return r.fetchKB(k) })}})
	}

	f := acqstatus.Feed{Type: "request", Name: req.RequestID, Status: "up_to_date",
		Title:         fmt.Sprintf("%d app(s), %d KB(s) requested by %s", len(req.Apps), len(req.KBs), req.CreatedBy),
		LatestVersion: fmt.Sprintf("%d package(s)", len(lr.ids))}
	var failed, fresh []string
	for _, id := range lr.ids {
		switch {
		case r.rep.Failures[id] != "":
			failed = append(failed, id+": "+r.rep.Failures[id])
		case slices.Contains(r.rep.New, id):
			fresh = append(fresh, id)
		}
	}
	switch {
	case len(failed) > 0:
		f.Status, f.Detail = "failed", strings.Join(failed, "; ")
	case len(fresh) > 0:
		f.Status, f.Detail = "new", strings.Join(fresh, ", ")
	case len(warned) > 0:
		f.Detail = "nothing packageable: " + strings.Join(warned, ", ")
	default:
		f.Detail = "everything requested was sent earlier"
	}
	if len(warned) > 0 && f.Status != "up_to_date" {
		f.Detail += " (skipped: " + strings.Join(warned, ", ") + ")"
	}
	r.rep.Feeds = append(r.rep.Feeds, f)
}

// attempt fetches one package, unless this run already has it (the
// Microsoft feed fetched the same KB) or already failed it.
func (r *requestRun) attempt(rid, id string, fetch func() error) itemOutcome {
	switch {
	case slices.Contains(r.rep.New, id):
		return itemOutcome{result: acqstatus.ItemFetched}
	case r.rep.Failures[id] != "":
		return itemOutcome{result: acqstatus.ItemFailed, reason: shortReason(r.rep.Failures[id])}
	case r.dry:
		r.added(id)
		return itemOutcome{result: acqstatus.ItemFetched}
	}
	err := fetch()
	if err == nil {
		r.added(id)
		return itemOutcome{result: acqstatus.ItemFetched, reason: shortReason(r.notes[id])}
	}
	o := classify(err)
	if o.result == acqstatus.ItemUnsupported {
		r.rep.Warnings = append(r.rep.Warnings, fmt.Sprintf("request %s: %s skipped: %s", rid, id, err.Error()))
		delete(r.st.Failed, id)
		return o
	}
	r.fail(id, err)
	return o
}

// note records what the console should show for a package this run
// fetches (itemOutcome.reason of a fetched item).
func (r *requestRun) note(id, s string) {
	if r.notes == nil {
		r.notes = map[string]string{}
	}
	r.notes[id] = s
}

// wingetPackageID: <winget id>-<version>[-<arch>], within the manifest's
// package_id rule (64 chars of [A-Za-z0-9._-]).
func wingetPackageID(id, version, arch string) string {
	s := id + "-" + version
	if arch != "x64" {
		s += "-" + arch
	}
	clean := unsafeIDChars.ReplaceAllString(s, "-")
	// Characters were replaced ("Notepad++") or the id is too long: add a
	// hash of the original so different packages never share an id.
	if clean != s || len(clean) > 64 {
		h := sha256.Sum256([]byte(s))
		clean = clean[:min(len(clean), 55)] + "-" + hex.EncodeToString(h[:4])
	}
	s = clean
	return s
}

func (r *requestRun) fetchWinget(a acqrequest.App, arch string) error {
	m, murl, err := acquire.FetchWingetManifest(r.ctx, r.c.sourceClient(r.hc, acqpolicy.UpstreamWingetManifests), r.c.WingetManifestsURL, a.WingetID, a.Version)
	if errors.Is(err, acquire.ErrWingetNotFound) {
		return unsupportedItem(fmt.Sprintf("winget no longer lists version %s", a.Version),
			fmt.Sprintf("%s %s is not in the winget repository (newer version published, or package renamed)", a.WingetID, a.Version))
	}
	if err != nil {
		return fmt.Errorf("winget manifest: %w", err)
	}
	techs := make([]string, 0, len(a.Installed))
	for _, i := range a.Installed {
		techs = append(techs, i.Installer)
	}
	in, err := m.PickInstallerLike(arch, techs)
	if err != nil {
		var un *acquire.UnsupportedError
		if errors.As(err, &un) {
			return unsupportedItem(pickMSIReason(un.Reason, arch), un.Reason)
		}
		return err
	}
	if len(in.PackageDependencies) > 0 {
		// Not installed automatically: the update fails on endpoints that
		// lack them (OpenSSL needs the VC++ runtime), so say so up front.
		deps := strings.Join(in.PackageDependencies, ", ")
		autoWarn(fmt.Sprintf("%s %s needs %s installed first (winget dependencies); deploy %s before it where endpoints lack it",
			a.WingetID, m.Version, deps, map[bool]string{true: "that", false: "those"}[len(in.PackageDependencies) == 1]))
		// Also on the request item, so the console row says it.
		r.note(wingetPackageID(a.WingetID, a.Version, arch), "needs "+deps+" installed first (winget dependencies; not installed automatically)")
	}
	switch {
	case in.IsEXE():
		return r.fetchWingetExe(a, arch, m, murl, in)
	case in.IsMSIX():
		return r.fetchWingetMsix(a, arch, m, murl, in)
	case in.IsPortable():
		return r.fetchWingetPortable(a, arch, m, murl, in)
	}
	if in.Architecture != arch && in.Architecture != "neutral" {
		autoWarn(fmt.Sprintf("%s %s: no %s MSI; using the %s MSI for %s endpoints", a.WingetID, m.Version, arch, in.Architecture, arch))
	}
	code := in.MSIProductCode() // else read from the MSI once downloaded
	ver := m.Version
	if v := in.ARPVersion(); acqrequest.ValidVersion(v) {
		ver = v // what Apps & features will show, compared with endpoint inventory
	}
	file := wingetPackageID(a.WingetID, m.Version, arch) + ".msi"
	got, err := r.installerFile(a, m, in, file, false)
	if err != nil {
		return err
	}
	defer got.cleanup()
	if code == "" {
		if code, err = readMSICode(got.installer()); err != nil || !acqrequest.ValidProductCode(code) {
			got.discard()
			return unsupportedItem("MSI has no ProductCode",
				fmt.Sprintf("%s %s: could not read ProductCode from the MSI: %v", a.WingetID, m.Version, err))
		}
	}
	if got.archive != nil {
		if err := verifyArchivePrograms(got.tree, got.archive); err != nil {
			got.discard()
			return unsupportedItem(shortReason("a program in the zip has an invalid signature: "+err.Error()),
				fmt.Sprintf("%s %s (%s): %v", a.WingetID, m.Version, in.URL, err))
		}
	}
	vs, err := r.pinWingetMSI(a, m, in, got.installer())
	if err != nil {
		got.discard()
		return err
	}
	name := msiDisplayName(in, a, m)
	if name == "" {
		autoWarn(fmt.Sprintf("%s %s: no usable Apps & features name in the manifest or inventory; endpoints will not be offered it as an update automatically", a.WingetID, m.Version))
	}
	rel := in.ReleaseDate
	if _, err := time.Parse("2006-01-02", rel); err != nil {
		rel = ""
	}
	title := a.Name
	if title == "" {
		title = m.PackageName
	}
	if title == "" {
		title = a.WingetID
	}
	_, err = acquire.FetchURL(r.ctx, acquire.FetchURLOptions{URL: in.URL, SHA256: got.sha256, FileName: filepath.Base(got.path), PackageID: wingetPackageID(a.WingetID, a.Version, arch),
		Title: title + " " + ver, Vendor: wingetPublisher(in, m), Kind: "msi", ProductCode: code, PackageName: name, OS: "windows",
		Version: ver, Severity: "important", ReleaseDate: rel, Arch: arch, OutDir: r.downloads, SpecPath: r.spec, HTTP: r.hc, MinBuild: in.MinBuild(),
		Verified: "sha256(winget manifest " + murl + ")" + zipVerified(got.zip, got.archive), VendorSignature: vs, FromZip: got.zip, Archive: got.archive})
	return err
}

// pinWingetMSI: on a Windows acquisition host, a winget MSI with a valid
// Authenticode signature gets the revocation check and signer pin of
// signerpin.go (elsewhere MSIs cannot be verified: vendor_signature stays
// not_checked, the manifest SHA-256 is the check). An unsigned or invalid
// MSI is left to pmctl build, which records and refuses it as before.
func (r *requestRun) pinWingetMSI(a acqrequest.App, m *acquire.WingetManifest, in acquire.WingetInstaller, path string) (*manifest.VendorSignature, error) {
	if runtime.GOOS != "windows" && !authenticodeAnywhere {
		return nil, nil
	}
	sig, err := authenticode(path)
	if err != nil || !strings.EqualFold(sig.Status, "Valid") {
		return nil, nil
	}
	info := infoFromCert(sig.Leaf, sig.Issuer, sig.Subject)
	if info.CN == "" {
		return nil, nil
	}
	vs, err := pinInstaller(r.ctx, r.c, r.pins, pinKeyWinget(a.WingetID), m.Version, wingetPublisher(in, m), info)
	if err != nil {
		return nil, err
	}
	return &vs, nil
}

// msiDisplayName picks the package_name endpoints will be matched on: the
// manifest's Apps & features name, else the name the endpoints themselves
// report (if they agree and it carries no version), else the winget name.
func msiDisplayName(in acquire.WingetInstaller, a acqrequest.App, m *acquire.WingetManifest) string {
	cands := []string{in.ARPName()}
	var inv string
	agree := true
	for _, i := range a.Installed {
		if i.Name == "" {
			continue
		}
		if versionInName.MatchString(i.Name) {
			agree = false // "7-Zip 26.03 (x64 edition)": changes with every version
		}
		if inv == "" {
			inv = i.Name
		} else if !strings.EqualFold(inv, i.Name) {
			agree = false
		}
	}
	if agree {
		cands = append(cands, inv)
	}
	cands = append(cands, m.PackageName, a.Name)
	for _, c := range cands {
		if c = strings.TrimSpace(c); displayNameRe.MatchString(c) {
			return c
		}
	}
	return ""
}

func wingetPublisher(in acquire.WingetInstaller, m *acquire.WingetManifest) string {
	if m.Publisher != "" {
		return m.Publisher
	}
	for _, e := range in.ARP {
		if e.Publisher != "" {
			return e.Publisher
		}
	}
	pub, _, _ := strings.Cut(m.ID, ".")
	return pub
}

// buildSuffixRe is the "(26200.9711)" the intelligence appends to update
// titles; catalog titles never carry it.
var buildSuffixRe = regexp.MustCompile(`\s*\(\d{4,6}\.\d+\)\s*$`)

// kbProducts are the catalog product texts to try for k, most specific
// first: the update title (without the build suffix), the catalog name of
// the Windows release, the MSRC product, and for a release that shares its
// cumulative update with an older one (25H2 with 24H2) the older one's
// catalog name, whose row is the same file.
func kbProducts(k acqrequest.KB) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(buildSuffixRe.ReplaceAllString(k.Title, ""))
	if kw, ok := acqpolicy.LookupKnown(k.Product, k.Build, k.Arch); ok {
		add(kw.CatalogProduct)
	}
	add(k.Product)
	if base := acqpolicy.SharedKBBase(k.Build); base > 0 {
		for _, kw := range acqpolicy.Known {
			if kw.Build == base && kw.Arch == k.Arch && kw.Server == k.Server {
				add(kw.CatalogProduct)
			}
		}
	}
	return out
}

func (r *requestRun) fetchKB(k acqrequest.KB) error {
	prods := kbProducts(k)
	if len(prods) == 0 {
		return unsupportedItem("the request names no Windows product", k.KB+": the request names no product")
	}
	prod := prods[0]
	if r.cat == nil {
		r.cat, r.ms = acquire.NewCatalog(), acquire.NewMSRC()
		msHC := r.c.msClient(r.hc)
		r.cat.HTTP, r.ms.HTTP = msHC, msHC
		if r.c.CatalogURL != "" {
			r.cat.BaseURL = r.c.CatalogURL
		}
		if r.c.MSRCURL != "" {
			r.ms.BaseURL = r.c.MSRCURL
		}
	}
	var res *acquire.FetchResult
	var err error
	for _, p := range prods {
		res, err = acquire.FetchKB(r.ctx, r.cat, r.ms, acquire.FetchKBOptions{KB: k.KB, Product: p, Arch: k.Arch, MinBuild: k.Build, MaxBuild: k.Build,
			PackageID: k.KB + "-" + k.Arch + acqpolicy.KBPackageSuffix(prod, k.Server, k.Build), OutDir: r.downloads, SpecPath: r.spec, RecordUBR: r.c.ExpectedUBR, ExpectedUBR: r.st.WindowsUBR[k.KB+"/"+strconv.Itoa(k.Build)],
			SSU: acquire.NeedsStandaloneSSU(p, k.Build),
			SkipPrerequisite: func(id string) bool {
				_, done := r.st.Done[id]
				return done || slices.Contains(r.rep.New, id)
			}})
		if err == nil || !strings.HasPrefix(err.Error(), "no catalog row matches") {
			break // found, or a failure another product text would not fix
		}
	}
	if err != nil {
		return kbCatalogError(k, err)
	}
	for _, w := range res.Warnings {
		autoWarn(k.KB + ": " + w)
	}
	for _, pe := range res.Prerequisites {
		r.added(pe.PackageID) // a request naming it later in the run finds it in rep.New
	}
	return nil
}

// archiveRequests moves requests with no failed item to <dir>/done.
func archiveRequests(dir string, reqs []*loadedRequest, rep *autoReport) {
	for _, lr := range reqs {
		if requestHasFailure(lr, rep) {
			continue
		}
		moveInto(lr.path, filepath.Join(dir, "done"))
	}
}

// moveInto moves p into dir, never overwriting an earlier file.
func moveInto(p, dir string) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		autoWarn("acquisition requests: " + err.Error())
		return
	}
	dst := filepath.Join(dir, filepath.Base(p))
	if _, err := os.Stat(dst); err == nil {
		dst = filepath.Join(dir, fmt.Sprintf("%d-%s", autoNow().UnixNano(), filepath.Base(p)))
	}
	if err := os.Rename(p, dst); err != nil {
		autoWarn("acquisition requests: " + err.Error())
	}
}
