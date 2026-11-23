package intel

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Item is one installed thing reported by an endpoint (store.InventoryItem).
type Item struct {
	Kind    string // kb | product | app | pkg | agent
	ID      string // KB number, MSI product code or uninstall-registry key name
	Name    string // display name
	Version string // display version
	Scope   string // "user": a per-user install (user hive); "" machine-wide
}

// Endpoint is what the matcher needs to know about one machine.
type Endpoint struct {
	OS        string // windows | linux | macos
	OSVersion string // e.g. "Windows 11 Pro 21H2 (22000.2538)"
	Build     int
	Arch      string // x64 | arm64 | x86
	Inventory []Item
}

// OSUpdate is a newer Windows cumulative update for the endpoint.
type OSUpdate struct {
	WindowsRelease
	InstalledUBR int `json:"installed_ubr"`
	// Basis: build_revision when both revisions are known (reliable), else
	// kb_inventory (the KB is not in the endpoint's installed-updates list).
	Basis string `json:"basis"`
}

// AppUpdate is an installed application with a newer version available.
type AppUpdate struct {
	AppID            string `json:"app_id"`
	Name             string `json:"name"`
	InstalledName    string `json:"installed_name"`
	InstalledVersion string `json:"installed_version"`
	LatestVersion    string `json:"latest_version"`
	MatchedBy        string `json:"matched_by"` // product_code | name
	ProductCode      string `json:"product_code,omitempty"`
	// Installer: how the installed copy was installed (InstallerTech), so
	// the update is acquired in the same technology and replaces it.
	Installer string `json:"installer,omitempty"`
	// Target: the installed version that counts as current (ARPMax when the
	// index has it, else LatestVersion). Not part of the JSON form.
	Target string `json:"-"`
}

// Result is everything the endpoint is missing according to the intelligence.
type Result struct {
	OS []OSUpdate `json:"os"`
	// Apps with a newer version; Current counts matched apps that are up to date.
	Apps      []AppUpdate `json:"apps"`
	Current   int         `json:"current"`
	Unmatched int         `json:"unmatched"` // installed apps not found in the index

	// CurrentOS: cumulative updates known for the endpoint's build that it
	// already has (KB in inventory, or at/past that revision). CurrentApps:
	// matched apps that are up to date (Current counts them). Neither is
	// part of the JSON form (fleet status uses them).
	CurrentOS   []WindowsRelease `json:"-"`
	CurrentApps []AppUpdate      `json:"-"`
}

// Index is a Doc prepared for matching. It is read-only after NewIndex.
type Index struct {
	Doc       Doc
	byCode    map[string][]int
	byName    map[string][]int
	normNames [][]string // per app, Normalize(Names[i]) computed once
	windows   map[int][]WindowsRelease
	memo      sync.Map // Item ID+name -> lookupResult

	// Doc.Resolved by lower-case app id (built on first use, ResolvedFor).
	resolvedOnce sync.Once
	resolved     map[string][]Resolved
}

type memoKey struct{ id, name string }

type lookupResult struct {
	i  int
	by string
}

func NewIndex(d Doc) *Index {
	ix := &Index{Doc: d, byCode: map[string][]int{}, byName: map[string][]int{}, windows: map[int][]WindowsRelease{},
		normNames: make([][]string, len(d.Apps))}
	for i, a := range d.Apps {
		for _, c := range a.Codes {
			ix.byCode[strings.ToLower(c)] = append(ix.byCode[strings.ToLower(c)], i)
		}
		seen := map[string]bool{}
		for _, n := range a.Names {
			k := Normalize(n)
			if k != "" && !seen[k] {
				seen[k] = true
				ix.byName[k] = append(ix.byName[k], i)
				ix.normNames[i] = append(ix.normNames[i], k)
			}
		}
	}
	for _, w := range d.Windows {
		ix.windows[w.Build] = append(ix.windows[w.Build], w)
	}
	return ix
}

var ubrRe = regexp.MustCompile(`\((\d{4,6})\.(\d+)\)`)

// Match lists what ep is missing. Only Windows endpoints are matched: the
// app index (winget) and the cumulative updates are Windows-specific.
func (ix *Index) Match(ep Endpoint) Result {
	res := Result{OS: []OSUpdate{}, Apps: []AppUpdate{}}
	if ix == nil || ep.OS != "windows" {
		return res
	}
	kbs := map[string]bool{}
	for _, it := range ep.Inventory {
		if it.Kind == "kb" {
			kbs[strings.ToUpper(it.ID)] = true
		}
	}
	ubr := 0
	if m := ubrRe.FindStringSubmatch(ep.OSVersion); m != nil {
		ubr, _ = strconv.Atoi(m[2])
	}
	server := strings.Contains(strings.ToLower(ep.OSVersion), "server")
	for _, w := range ix.windows[ep.Build] {
		if w.Server != server || !strings.EqualFold(w.Arch, ep.Arch) {
			continue
		}
		if kbs[strings.ToUpper(w.KB)] {
			res.CurrentOS = append(res.CurrentOS, w)
			continue
		}
		basis := "kb_inventory"
		if w.UBR > 0 && ubr > 0 {
			if ubr >= w.UBR {
				res.CurrentOS = append(res.CurrentOS, w)
				continue // already at or past that revision (a later update is installed)
			}
			basis = "build_revision"
		}
		res.OS = append(res.OS, OSUpdate{WindowsRelease: w, InstalledUBR: ubr, Basis: basis})
	}

	// An app can be installed more than once on one machine (an old EXE
	// install next to a newer MSI, a per-user and a machine-wide copy). Per
	// matched app only the highest installed version counts: that is what
	// the endpoint effectively runs, and it is classified once.
	type matched struct {
		it Item
		by string
	}
	best := map[int]matched{}
	var order []int
	for _, it := range ep.Inventory {
		if it.Kind != "product" || it.Name == "" {
			continue
		}
		i, by := ix.lookup(it)
		if i < 0 {
			res.Unmatched++
			continue
		}
		prev, ok := best[i]
		if !ok {
			order = append(order, i)
			best[i] = matched{it, by}
			continue
		}
		if CompareVersions(it.Version, prev.it.Version) > 0 {
			best[i] = matched{it, by}
		}
	}
	for _, i := range order {
		m := best[i]
		a, it := ix.Doc.Apps[i], m.it
		target := a.Version
		if a.ARPMax != "" {
			target = a.ARPMax
		}
		u := AppUpdate{AppID: a.ID, Name: a.Name, InstalledName: it.Name, InstalledVersion: it.Version, LatestVersion: a.Version, MatchedBy: m.by, Target: target}
		if strings.HasPrefix(it.ID, "{") {
			u.ProductCode = it.ID
		}
		u.Installer = InstallerTech(it)
		if it.Version == "" || CompareVersions(it.Version, target) >= 0 {
			res.Current++
			res.CurrentApps = append(res.CurrentApps, u)
			continue
		}
		res.Apps = append(res.Apps, u)
	}
	sort.Slice(res.Apps, func(i, j int) bool { return strings.ToLower(res.Apps[i].Name) < strings.ToLower(res.Apps[j].Name) })
	return res
}

// ReleaseUBR is the build revision cumulative update kb brings build to on
// arch (server: Windows Server), 0 when the intelligence does not list it.
// The store uses it to prove a cumulative update installed by the
// endpoint's revision when Windows no longer lists the KB.
func (ix *Index) ReleaseUBR(kb string, build int, arch string, server bool) int {
	if ix == nil {
		return 0
	}
	for _, w := range ix.windows[build] {
		if w.Server == server && strings.EqualFold(w.Arch, arch) && strings.EqualFold(w.KB, kb) {
			return w.UBR
		}
	}
	return 0
}

// lookup finds the app for an installed item: by product code / registry
// key name first (exact), then by normalised display name. Ambiguous
// matches are not guessed. Results are memoised (the fleet view looks up the
// same programs on every endpoint).
func (ix *Index) lookup(it Item) (int, string) {
	key := memoKey{it.ID, it.Name}
	if v, ok := ix.memo.Load(key); ok {
		r := v.(lookupResult)
		return r.i, r.by
	}
	i, by := ix.lookupSlow(it)
	ix.memo.Store(key, lookupResult{i, by})
	return i, by
}

func (ix *Index) lookupSlow(it Item) (int, string) {
	norm := Normalize(it.Name)
	if c := ix.byCode[strings.ToLower(it.ID)]; len(c) > 0 {
		if len(c) == 1 {
			return c[0], "product_code"
		}
		for _, i := range c { // several packages claim this code: the name decides
			for _, n := range ix.normNames[i] {
				if n == norm {
					return i, "product_code"
				}
			}
		}
		return -1, ""
	}
	if norm != "" {
		if i := ix.nameMatch(ix.sameArch(ix.byName[norm], it.Name), it); i >= 0 {
			return i, "name"
		}
	}
	// A Java name keeps its line ("…kit21"); an index entry whose names carry
	// no version ("Java SE Development Kit": winget's normalised names drop
	// versions) is still the same app.
	if alt := normalize(it.Name, false); alt != "" && alt != norm {
		if i := ix.nameMatch(ix.sameArch(ix.byName[alt], it.Name), it); i >= 0 {
			return i, "name"
		}
	}
	return -1, ""
}

// nameMatch is sameAppByName, and for a Java name whose candidates are
// several Java lines (Temurin 8/11/17/21 all normalise alike in winget's
// index) the one candidate of the installed version's line: an installed
// 21.0.5 is the 21 package, never 17 or 8.
func (ix *Index) nameMatch(cands []int, it Item) int {
	if i := ix.sameAppByName(cands); i >= 0 || len(cands) < 2 {
		return i
	}
	if !javaNameRe.MatchString(strings.ToLower(parenRe.ReplaceAllString(it.Name, " "))) {
		return -1
	}
	line := versionMajor(it.Version)
	if line < 0 {
		return -1
	}
	var same []int
	for _, i := range cands {
		if versionMajor(ix.Doc.Apps[i].Version) == line {
			same = append(same, i)
		}
	}
	if len(same) == 0 {
		return -1
	}
	return ix.sameAppByName(same)
}

// versionMajor is the leading number of a version ("21.0.5.11" → 21,
// "1.8.0_431" → 8, the Java 8 style), -1 when there is none.
func versionMajor(v string) int {
	f := strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	if len(f) == 0 {
		return -1
	}
	n, err := strconv.Atoi(f[0])
	if err != nil {
		return -1
	}
	if n == 1 && len(f) > 1 { // 1.8.0 = Java 8
		if m, err := strconv.Atoi(f[1]); err == nil {
			return m
		}
	}
	return n
}

// archSegments: winget ids of per-architecture packages end in one
// (Microsoft.VCRedist.2015+.x64 / .x86 / .arm64).
var archSegments = map[string]string{"x64": "x64", "amd64": "x64", "x86": "x86", "arm64": "arm64"}

// nameArch is the architecture an installed display name mentions ("" if
// none): "… Redistributable (x86) - 14.44" → x86.
func nameArch(name string) string {
	switch m := archRe.FindString(strings.ToLower(name)); m {
	case "x64", "amd64", "64-bit", "64 bit", "win64":
		return "x64"
	case "x86", "32-bit", "32 bit", "win32":
		return "x86"
	case "arm64":
		return "arm64"
	}
	return ""
}

// appArch is the architecture a winget id is for ("" if it names none).
func appArch(id string) string {
	segs := strings.Split(strings.ToLower(id), ".")
	return archSegments[segs[len(segs)-1]]
}

// sameArch narrows display-name candidates to the architecture the
// installed name mentions. Normalize drops architecture, so the x86 and
// x64 VC++ redistributables have the same normalised name; without this
// both installed copies counted as one app and the newer x86 one hid an
// outdated x64 one. Candidates not built for one architecture stay.
func (ix *Index) sameArch(cands []int, installedName string) []int {
	tag := nameArch(installedName)
	if tag == "" {
		return cands
	}
	var same, neutral []int
	for _, i := range cands {
		switch appArch(ix.Doc.Apps[i].ID) {
		case tag:
			same = append(same, i)
		case "":
			neutral = append(neutral, i)
		}
	}
	if len(same) > 0 {
		return same
	}
	return neutral
}

// variantSuffixes mark pre-release or alternative packagings of an app
// (Google.Chrome.Beta, Mozilla.Firefox.MSIX, VideoLAN.VLC.Nightly…).
var variantSuffixes = map[string]bool{"beta": true, "dev": true, "canary": true, "nightly": true, "preview": true, "insiders": true,
	"insider": true, "alpha": true, "rc": true, "ptb": true, "msix": true, "portable": true, "esr": true}

// isVariant reports whether a winget id names a pre-release or alternative
// packaging: any segment after the publisher (Google.Chrome.Beta.EXE).
func isVariant(id string) bool {
	segs := strings.Split(id, ".")
	for _, s := range segs[1:] {
		if variantSuffixes[strings.ToLower(s)] {
			return true
		}
	}
	return false
}

// sameAppByName resolves a display-name match. One candidate is used as is.
// Several candidates (e.g. Google.Chrome and Google.Chrome.EXE, or
// Firefox's per-language packages) count as one app only when, ignoring
// pre-release/alternative packagings, they all agree on the latest version;
// otherwise the match is ambiguous and not guessed.
func (ix *Index) sameAppByName(cands []int) int {
	if len(cands) == 1 {
		return cands[0]
	}
	best, version := -1, ""
	for _, i := range cands {
		a := ix.Doc.Apps[i]
		if isVariant(a.ID) {
			continue
		}
		switch {
		case best < 0:
			best, version = i, a.Version
		case a.Version != version:
			return -1
		case len(a.ID) < len(ix.Doc.Apps[best].ID):
			best = i // prefer the base package id (Google.Chrome over Google.Chrome.EXE)
		}
	}
	return best
}

// Installed technologies (InstallerTech).
const (
	TechMSI  = "msi"  // Windows Installer product (key named by its product code)
	TechInno = "inno" // Inno Setup (uninstall key "<AppId>_is1")
	TechEXE  = "exe"  // another machine-wide EXE installer
	TechUser = "user" // a per-user install
	TechMSIX = "msix" // an MSIX / Store package
)

// InstallerTech is how an installed Windows app was installed, from its
// inventory entry, "" for non-Windows items. Updating it with an installer
// of another technology fails (MSI over an EXE install: 1603) or adds a
// second copy next to it.
func InstallerTech(it Item) string {
	switch {
	case it.Kind == "appx":
		return TechMSIX
	case it.Kind != "product":
		return ""
	case it.Scope == "user":
		return TechUser
	case strings.HasPrefix(it.ID, "{"):
		return TechMSI
	case strings.HasSuffix(strings.ToLower(it.ID), "_is1"):
		return TechInno
	}
	return TechEXE
}

var (
	parenRe   = regexp.MustCompile(`\([^)]*\)`)
	versionRe = regexp.MustCompile(`\bv?\d+(\.\d+)+\b`)
	// Java's version styles keep the Java line (Java 17 and Java 21 are
	// different apps, installed side by side): "21.0.5+11" → "21",
	// "8u432-b06" → "8", and "Java 8 Update 431" → "Java 8".
	javaBuildRe  = regexp.MustCompile(`\b(\d+)(\.\d+)+\+\d+\b`)
	javaUpdateRe = regexp.MustCompile(`\b(\d+)u\d+(-b\d+)?\b`)
	updateNRe    = regexp.MustCompile(`\bupdate \d+\b`)
	// javaNameRe: a Java runtime or JDK display name (Oracle, Temurin,
	// OpenJDK builds, Corretto, Zulu, Liberica, Semeru).
	javaDottedRe = regexp.MustCompile(`\bv?(\d+)(\.\d+)+\b`)
	javaNameRe   = regexp.MustCompile(`\b(java|jdk|jre|openjdk|temurin|corretto|zulu|liberica|semeru)\b`)
	archRe       = regexp.MustCompile(`\b(x64|x86|amd64|arm64|64-bit|32-bit|64 bit|32 bit|win64|win32)\b`)
	nonAlnum     = regexp.MustCompile(`[^\p{L}\p{N}]+`) // keep letters of every script
)

// Normalize reduces a display name to letters and digits without versions,
// architecture or parenthetical qualifiers, in the spirit of winget's
// normalised names: "Mozilla Firefox (x64 en-US)" → "mozillafirefox",
// "7-Zip 24.08 (x64)" → "7zip". winget's own "(X64)" suffixes are dropped too.
// Java's version styles are versions too: "Java 8 Update 431 (64-bit)" →
// "java8", "Eclipse Temurin JDK with Hotspot 21.0.5+11 (x64)" →
// "eclipsetemurinjdkwithhotspot21", "… 8u432-b06 (x64)" → "…hotspot8".
func Normalize(s string) string { return normalize(s, true) }

// normalize is Normalize; javaLine false drops a Java name's version
// entirely instead of keeping its major (the lookup's fallback).
func normalize(s string, javaLine bool) string {
	s = strings.ToLower(s)
	s = parenRe.ReplaceAllString(s, " ")
	// Java's version styles only for Java names: "Update 2" or "1.2+3" in
	// another app's name keep their old normal form (and match keys).
	java := javaNameRe.MatchString(s)
	if java && javaLine {
		// Keep the major (the Java line) of "21.0.5+11" and of Oracle's
		// plain "21.0.5": JDK 17 and JDK 21 are different apps.
		s = javaBuildRe.ReplaceAllString(s, " $1 ")
		s = javaDottedRe.ReplaceAllString(s, " $1 ")
	} else if java {
		s = javaBuildRe.ReplaceAllString(s, " ") // the whole "21.0.5+11", so "11" is not left behind
	}
	s = versionRe.ReplaceAllString(s, " ")
	if java {
		s = javaUpdateRe.ReplaceAllString(s, " $1 ")
		s = updateNRe.ReplaceAllString(s, " ")
	}
	s = archRe.ReplaceAllString(s, " ")
	return nonAlnum.ReplaceAllString(s, "")
}

// CompareVersions compares dotted versions numerically segment by segment
// ("10.0.2" < "10.0.10"); non-numeric parts compare as text. -1, 0 or 1.
func CompareVersions(a, b string) int {
	as, bs := splitVersion(a), splitVersion(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case x == y:
			continue
		case xerr == nil && yerr == nil:
			if xn < yn {
				return -1
			}
			if xn > yn {
				return 1
			}
		case x == "":
			if yn == 0 && yerr == nil {
				continue // 1.2 == 1.2.0
			}
			return -1
		case y == "":
			if xn == 0 && xerr == nil {
				continue
			}
			return 1
		default:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVersion(v string) []string {
	return strings.FieldsFunc(strings.TrimSpace(v), func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' || r == ' ' })
}

// OutOfSupportAfter: a Windows build whose newest cumulative update is older
// than this (relative to the intelligence document) no longer gets monthly
// security updates from Microsoft.
const OutOfSupportAfter = 75 * 24 * time.Hour

// OSSupport says whether the endpoint's Windows build still receives
// updates: "supported", "out_of_support" (newest cumulative update older
// than OutOfSupportAfter; lastUpdate is its release date) or "" when the
// build is unknown to the intelligence or the endpoint is not Windows.
func (ix *Index) OSSupport(ep Endpoint) (status, lastUpdate string) {
	if ix == nil || ep.OS != "windows" {
		return "", ""
	}
	server := strings.Contains(strings.ToLower(ep.OSVersion), "server")
	for _, w := range ix.windows[ep.Build] {
		if w.Server != server || !strings.EqualFold(w.Arch, ep.Arch) || w.ReleaseDate == "" {
			continue
		}
		if w.ReleaseDate > lastUpdate {
			lastUpdate = w.ReleaseDate
		}
	}
	if lastUpdate == "" {
		return "", ""
	}
	asOf, err := time.Parse(time.RFC3339, ix.Doc.GeneratedAt)
	if err != nil {
		asOf = time.Now()
	}
	last, err := time.Parse("2006-01-02", lastUpdate)
	if err != nil {
		return "", ""
	}
	if asOf.Sub(last) > OutOfSupportAfter {
		return "out_of_support", lastUpdate
	}
	return "supported", lastUpdate
}
