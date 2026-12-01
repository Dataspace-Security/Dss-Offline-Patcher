package acquire

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Microsoft's real CDN files for Google.Chrome.EXE (1 Dec 2026): the
// versionData (MSZIP) whose SHA-256 the signed index lists, and the 158.0.8127.89
// merged manifest whose SHA-256 the versionData lists.
const chromeIndexHash = "1936b18bd8f725aa9c4ee455bbe928a5f39c4ee905b1c6be0293cc6098b91a2e"

func fakeCDN(t *testing.T, manifest []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	vd, err := os.ReadFile("testdata/winget-cdn-chrome-versionData.mszyml")
	if err != nil {
		t.Fatal(err)
	}
	var github atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cache/packages/Google.Chrome.EXE/1936b18b/versionData.mszyml":
			w.Write(vd)
		case "/cache/manifests/g/Google/Chrome/EXE/158.0.8127.89/bc9b":
			w.Write(manifest)
		default:
			if strings.HasPrefix(r.URL.Path, "/github/") {
				github.Add(1)
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	currentIndex.Store(&wingetIndex{url: srv.URL + "/cache/source2.msix", base: srv.URL + "/cache/", fetchedAt: time.Now(),
		hashes: map[string]string{"google.chrome.exe": chromeIndexHash}, versions: map[string][]cdnVersion{}})
	saved := githubManifestsBase
	githubManifestsBase = srv.URL + "/github"
	t.Cleanup(func() { currentIndex.Store(nil); githubManifestsBase = saved })
	return srv, &github
}

func TestWingetCDNVerifiedChain(t *testing.T) {
	manifest, err := os.ReadFile("testdata/winget-cdn-chrome-158.0.8127.89.yaml")
	if err != nil {
		t.Fatal(err)
	}
	srv, github := fakeCDN(t, manifest)
	m, u, merged, err := fetchWingetManifest(context.Background(), srv.Client(), "", "Google.Chrome.EXE", "158.0.8127.89")
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "Google.Chrome.EXE" || m.Version != "158.0.8127.89" || len(m.Installers) == 0 || !strings.HasSuffix(u, "/158.0.8127.89/bc9b") || merged == nil {
		t.Fatalf("manifest %+v from %s", m, u)
	}
	if github.Load() != 0 {
		t.Fatal("GitHub asked although the CDN answered")
	}
	// The Library gets the description from the same merged manifest.
	r, err := ResolveWinget(context.Background(), srv.Client(), "", "Google.Chrome.EXE", "158.0.8127.89", time.Now())
	if err != nil || r.Publisher == "" || r.Description == "" || len(r.Installers) == 0 {
		t.Fatalf("library: %+v %v", r, err)
	}
	// A version the CDN does not list: GitHub (here a stub with nothing) is the fallback.
	if _, _, _, err := fetchWingetManifest(context.Background(), srv.Client(), "", "Google.Chrome.EXE", "1.0"); !errors.Is(err, ErrWingetNotFound) || github.Load() == 0 {
		t.Fatalf("fallback for an unknown version: %v (github asked %d)", err, github.Load())
	}
}

func TestWingetCDNTamperedNoFallback(t *testing.T) {
	manifest, _ := os.ReadFile("testdata/winget-cdn-chrome-158.0.8127.89.yaml")
	bad := []byte(strings.Replace(string(manifest), "https://dl.google.com/", "https://evil.example/", 1))
	srv, github := fakeCDN(t, bad)
	_, _, _, err := fetchWingetManifest(context.Background(), srv.Client(), "", "Google.Chrome.EXE", "158.0.8127.89")
	if !errors.Is(err, ErrWingetTampered) {
		t.Fatalf("tampered manifest: %v", err)
	}
	if github.Load() != 0 {
		t.Fatal("fell back to GitHub after a hash mismatch")
	}
	// A versionData that is not the one the index names: refused too.
	ix := currentIndex.Load()
	ix.hashes["google.chrome.exe"] = strings.Repeat("ab", 32)
	ix.versions = map[string][]cdnVersion{}
	if _, _, _, err := fetchWingetManifest(context.Background(), srv.Client(), "", "Google.Chrome.EXE", "158.0.8127.89"); !errors.Is(err, ErrWingetTampered) && !errors.Is(err, ErrWingetNotFound) {
		t.Fatalf("version data with another hash: %v", err)
	}
}

func TestMSZIPRealVersionData(t *testing.T) {
	b, _ := os.ReadFile("testdata/winget-cdn-chrome-versionData.mszyml")
	out, err := maybeMSZIP(b, 1<<20)
	if err != nil || !strings.Contains(string(out), "rP: manifests/g/Google/Chrome/EXE/158.0.8127.89/bc9b") {
		t.Fatalf("decoded: %v %q", err, out[:min(80, len(out))])
	}
	if _, err := maybeMSZIP(b[:len(b)-10], 1<<20); err == nil {
		t.Fatal("truncated MSZIP accepted")
	}
	if _, err := maybeMSZIP(b, 100); err == nil {
		t.Fatal("size limit ignored")
	}
}

// The block check of an MSIX member: size, block count and every block.
func TestVerifyBlocks(t *testing.T) {
	data := make([]byte, 3*msixBlockSize+100)
	for i := range data {
		data[i] = byte(i * 7)
	}
	bm := blockMapFor("Public\\index.db", data)
	if err := verifyBlocks(bm, "Public/index.db", data); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), data...)
	bad[2*msixBlockSize+5] ^= 1
	if err := verifyBlocks(bm, "Public/index.db", bad); err == nil || !strings.Contains(err.Error(), "block 2") {
		t.Fatalf("changed block: %v", err)
	}
	if err := verifyBlocks(bm, "Public/index.db", data[:len(data)-1]); err == nil {
		t.Fatal("shorter file accepted")
	}
	if err := verifyBlocks(bm, "Public/other.db", data); err == nil {
		t.Fatal("unlisted member accepted")
	}
}

func blockMapFor(name string, data []byte) []byte {
	var sb strings.Builder
	sb.WriteString(`<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">`)
	sb.WriteString(`<File Name="` + name + `" Size="` + itoa64(len(data)) + `">`)
	for i := 0; i < len(data); i += msixBlockSize {
		h := sha256.Sum256(data[i:min(i+msixBlockSize, len(data))])
		sb.WriteString(`<Block Hash="` + base64.StdEncoding.EncodeToString(h[:]) + `"/>`)
	}
	sb.WriteString(`</File></BlockMap>`)
	return []byte(sb.String())
}

func itoa64(n int) string { return strconv.Itoa(n) }

// Quoted scalars folded over several lines, as in the CDN's merged manifests.
func TestYAMLFoldedQuoted(t *testing.T) {
	v, err := parseYAMLMini([]byte("Description: \"A more simple, secure, and faster web browser than ever, with Google\\u2019s\n  smarts built-in.\"\nOther: 'one\n  two\n\n  three'\nLast: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["Description"] != "A more simple, secure, and faster web browser than ever, with Google’s smarts built-in." || m["Other"] != "one two\nthree" || m["Last"] != "x" {
		t.Fatalf("%q", m)
	}
	if _, err := parseYAMLMini([]byte("A: \"never closed\n  still open\nB: x\n")); err == nil {
		t.Fatal("unterminated quoted string accepted")
	}
	// Plain text continued on more-indented lines (CRLF, as the CDN serves
	// it), and YAML's \xNN escape (U+00NN, not a raw byte).
	v, err = parseYAMLMini([]byte("Description: Firefox Browser, also known as Mozilla Firefox, is\r\n  a free and open-source web browser\r\n\r\n  by Mozilla.\r\nCopyright: \"\\xA9 Mozilla\"\r\nTags:\r\n- browser\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	m = v.(map[string]any)
	if m["Description"] != "Firefox Browser, also known as Mozilla Firefox, is a free and open-source web browser\nby Mozilla." || m["Copyright"] != "© Mozilla" {
		t.Fatalf("%q", m)
	}
}

func TestYAMLEscapesAndLimits(t *testing.T) {
	v, err := parseYAMLMini([]byte("Custom: \"/D=C:\\\\xampp\"\nCopyright: \"\\xA9 Example\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["Custom"] != `/D=C:\xampp` || m["Copyright"] != "© Example" {
		t.Fatalf("%q", m)
	}
	// Hostile input: a never-closed string over many lines is refused fast.
	var b strings.Builder
	b.WriteString("A: \"start\n")
	for i := 0; i < 200000; i++ {
		b.WriteString("  \\\" x\n")
	}
	start := time.Now()
	if _, err := parseYAMLMini([]byte(b.String())); err == nil {
		t.Fatal("accepted")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}
