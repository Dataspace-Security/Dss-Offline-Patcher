package acquire

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"offpatch/internal/acquire/authenticode"
	"offpatch/internal/intel"
)

// Winget package details from Microsoft's own CDN (as the winget client
// fetches them), verified hash by hash from the Microsoft-signed index:
//
//	source2.msix  Microsoft signature -> AppxBlockMap.xml -> every block of
//	              Public/index.db (VerifiedMSIXMember)
//	index.db      packages.hash = SHA-256 of the package's versionData.mszyml
//	versionData   for each version: the manifest's path (rP) and SHA-256 (s256H)
//	manifest      merged installer + locale manifest; InstallerSha256 for the
//	              installer download (checked as before)
//
// Nothing that fails a check is used. GitHub (raw.githubusercontent.com,
// which rate-limits anonymous clients per IP address) is only a fallback when
// the CDN does not have a package or version; never after a hash mismatch.

// errCDNFallback: the CDN has no answer for this package/version; GitHub may.
var errCDNFallback = errors.New("not available from the winget CDN")

// ErrWingetTampered: a CDN file does not match the hash the signed index
// chain gives for it. Treated as tampering: no fallback, the item fails.
var ErrWingetTampered = errors.New("winget CDN file does not match its signed hash (possible tampering)")

const maxVersionData = 8 << 20

type wingetIndex struct {
	url, base  string
	apps       []intel.App
	source     string
	hashes     map[string]string // lower-case package id -> hex SHA-256 of versionData
	ids        map[string]string // lower-case package id -> the id as the index spells it (CDN paths are case-sensitive)
	signer     *authenticode.Result
	fetchedAt  time.Time
	versionsMu sync.Mutex
	versions   map[string][]cdnVersion // lower-case id -> parsed versionData
}

type cdnVersion struct{ version, path, sha256 string }

// currentIndex is the verified index of this run (WingetApps), reused by
// every manifest lookup and by a later WingetApps call for the same URL.
var currentIndex atomic.Pointer[wingetIndex]

// indexRefused holds why the index downloaded this run failed Microsoft's
// signature check. Then no winget details are taken at all this run (not
// even from GitHub): a forged index is an attack, never "the CDN lacks it".
var indexRefused atomic.Pointer[string]

// ErrWingetIndexUnverified: the winget index did not verify as Microsoft's.
var ErrWingetIndexUnverified = errors.New("the winget index from Microsoft's CDN failed its signature check")

// wingetIndexMaxAge: a verified index is reused within a run for this long.
var wingetIndexMaxAge = 2 * time.Hour

// cdnBase is the cache root of an index URL ".../cache/source2.msix", or ""
// when the URL has another shape (no CDN lookups then).
func cdnBase(indexURL string) string {
	u, err := url.Parse(indexURL)
	if err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Path, "/source2.msix") {
		return ""
	}
	u.Path = strings.TrimSuffix(u.Path, "source2.msix")
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// WingetIndexSigner describes who signed the index this run verified
// ("" before WingetApps ran).
func WingetIndexSigner() string {
	ix := currentIndex.Load()
	if ix == nil || ix.signer == nil {
		return ""
	}
	return fmt.Sprintf("%s (%s, issued by %s)", ix.signer.Signer, ix.signer.Organization, ix.signer.Issuer)
}

// cdnManifest returns the verified merged manifest of id at version from
// the CDN, errCDNFallback when the CDN has none, or another error.
func cdnManifest(ctx context.Context, hc *http.Client, id, version string) ([]byte, string, error) {
	ix := currentIndex.Load()
	if ix == nil {
		if why := indexRefused.Load(); why != nil {
			return nil, "", fmt.Errorf("%w (%s): winget app details are refused this run, also from GitHub", ErrWingetIndexUnverified, *why)
		}
	}
	if ix == nil || ix.base == "" {
		return nil, "", errCDNFallback
	}
	vs, err := ix.versionData(ctx, hc, id)
	if err != nil {
		return nil, "", err
	}
	for _, v := range vs {
		if v.version != version {
			continue
		}
		if strings.Contains(v.path, "..") || strings.HasPrefix(v.path, "/") || strings.Contains(v.path, "://") {
			return nil, "", fmt.Errorf("winget CDN: refusing manifest path %q", v.path)
		}
		u := ix.base + v.path
		body, err := cdnGet(ctx, hc, u, maxWingetManifest)
		if err != nil {
			return nil, u, err
		}
		if got := sha256.Sum256(body); hex.EncodeToString(got[:]) != v.sha256 {
			return nil, u, fmt.Errorf("%w: %s", ErrWingetTampered, u)
		}
		if body, err = maybeMSZIP(body, maxWingetManifest); err != nil {
			return nil, u, fmt.Errorf("winget CDN %s: %w", u, err)
		}
		return body, u, nil
	}
	return nil, "", errCDNFallback
}

// versionData loads (once per run) and verifies the version list of id.
func (ix *wingetIndex) versionData(ctx context.Context, hc *http.Client, id string) ([]cdnVersion, error) {
	key := strings.ToLower(id)
	ix.versionsMu.Lock()
	vs, ok := ix.versions[key]
	ix.versionsMu.Unlock()
	if ok {
		return vs, nil
	}
	want := ix.hashes[key]
	if len(want) != 64 {
		return nil, errCDNFallback // not in the verified index
	}
	if canon := ix.ids[key]; canon != "" {
		id = canon // a request may spell the id in other case
	}
	u := ix.base + "packages/" + url.PathEscape(id) + "/" + want[:8] + "/versionData.mszyml"
	raw, err := cdnGet(ctx, hc, u, maxVersionData)
	if err != nil {
		return nil, err
	}
	if got := sha256.Sum256(raw); hex.EncodeToString(got[:]) != want {
		return nil, fmt.Errorf("%w: %s", ErrWingetTampered, u)
	}
	text, err := maybeMSZIP(raw, maxVersionData)
	if err != nil {
		return nil, fmt.Errorf("winget CDN %s: %w", u, err)
	}
	vs, err = parseVersionData(text)
	if err != nil {
		return nil, fmt.Errorf("winget CDN %s: %w", u, err)
	}
	ix.versionsMu.Lock()
	ix.versions[key] = vs
	ix.versionsMu.Unlock()
	return vs, nil
}

// cdnGet fetches with the shared retrying reader; a 404 means the CDN has
// nothing for it (fall back).
func cdnGet(ctx context.Context, hc *http.Client, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", DefaultUserAgent)
	b, err := doRead(ctx, hc, req, limit)
	if IsNotFound(err) {
		return nil, errCDNFallback
	}
	return b, err
}

func parseVersionData(b []byte) ([]cdnVersion, error) {
	v, err := parseYAMLMini(b)
	if err != nil {
		return nil, err
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("version data is not a mapping")
	}
	list, _ := root["vD"].([]any)
	if len(list) == 0 {
		return nil, errors.New("version data lists no versions")
	}
	var out []cdnVersion
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		cv := cdnVersion{version: str(m, "v"), path: str(m, "rP"), sha256: strings.ToLower(str(m, "s256H"))}
		if cv.version == "" || cv.path == "" || len(cv.sha256) != 64 {
			continue
		}
		out = append(out, cv)
	}
	if len(out) == 0 {
		return nil, errors.New("version data has no usable entries")
	}
	return out, nil
}

// MSZIP container (Windows Compression API): "\x0a\x51\xe5\xc0", a 24-byte
// header (with the uncompressed size at offset 8), then blocks of
// [4-byte compressed size]["CK"][raw deflate], each using the previous
// output as its dictionary.
var mszipMagic = []byte{0x0a, 0x51, 0xe5, 0xc0}

func maybeMSZIP(b []byte, limit int64) ([]byte, error) {
	if !bytes.HasPrefix(b, mszipMagic) {
		return b, nil
	}
	if len(b) < 24 {
		return nil, errors.New("MSZIP: truncated header")
	}
	size := binary.LittleEndian.Uint64(b[8:16])
	if size > uint64(limit) {
		return nil, fmt.Errorf("MSZIP: %d bytes uncompressed, more than %d", size, limit)
	}
	out := make([]byte, 0, size)
	for p := 24; p < len(b); {
		if p+4 > len(b) {
			return nil, errors.New("MSZIP: truncated block header")
		}
		n := int(binary.LittleEndian.Uint32(b[p:]))
		p += 4
		if n < 2 || p+n > len(b) || b[p] != 'C' || b[p+1] != 'K' {
			return nil, errors.New("MSZIP: bad block")
		}
		dict := out
		if len(dict) > 32<<10 {
			dict = dict[len(dict)-32<<10:]
		}
		r := flate.NewReaderDict(bytes.NewReader(b[p+2:p+n]), dict)
		blk, err := io.ReadAll(io.LimitReader(r, int64(size)-int64(len(out))+1))
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("MSZIP: %w", err)
		}
		out = append(out, blk...)
		if uint64(len(out)) > size {
			return nil, errors.New("MSZIP: more data than the header says")
		}
		p += n
	}
	if uint64(len(out)) != size {
		return nil, fmt.Errorf("MSZIP: %d bytes, header says %d", len(out), size)
	}
	return out, nil
}
