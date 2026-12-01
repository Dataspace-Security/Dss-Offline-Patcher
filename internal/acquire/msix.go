package acquire

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"offpatch/internal/acquire/authenticode"
)

// MSIX packages (the winget index source2.msix) are verified before any of
// their content is used: the package signature (AppxSignature.p7x) must
// verify, chain to a trusted root and name the expected organisation; the
// signed block map (AppxBlockMap.xml) must be the one the signature covers;
// and the member's every 64 KiB block must match the block map.

const (
	msixBlockSize  = 64 << 10
	maxMSIXMeta    = 4 << 20 // signature and block map
	blockMapSHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
)

type msixBlockMap struct {
	HashMethod string `xml:"HashMethod,attr"`
	Files      []struct {
		Name   string `xml:"Name,attr"`
		Size   int64  `xml:"Size,attr"`
		Blocks []struct {
			Hash string `xml:"Hash,attr"`
		} `xml:"Block"`
	} `xml:"File"`
}

// VerifiedMSIXMember returns member (e.g. "Public/index.db") from the MSIX
// package at path once the package signature, its signer organisation
// (wantOrg, case-insensitive) and the member's blocks all verify.
func VerifiedMSIXMember(path, member, wantOrg string, max int64, o authenticode.Options) ([]byte, *authenticode.Result, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, err
	}
	defer zr.Close()
	read := func(name string, limit int64) ([]byte, error) {
		var hit *zip.File
		for _, f := range zr.File {
			if f.Name == name {
				if hit != nil {
					return nil, fmt.Errorf("%s appears twice in the package", name)
				}
				hit = f
			}
		}
		if hit == nil {
			return nil, fmt.Errorf("%s not in the package", name)
		}
		rc, err := hit.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > limit {
			return nil, fmt.Errorf("%s larger than %d bytes", name, limit)
		}
		return b, nil
	}
	sig, err := read("AppxSignature.p7x", maxMSIXMeta)
	if err != nil {
		return nil, nil, fmt.Errorf("package signature: %w", err)
	}
	bm, err := read("AppxBlockMap.xml", maxMSIXMeta)
	if err != nil {
		return nil, nil, fmt.Errorf("package block map: %w", err)
	}
	res, err := authenticode.VerifyAppx(sig, bm, o)
	if err != nil {
		return nil, nil, fmt.Errorf("package signature: %w", err)
	}
	if !strings.EqualFold(res.Organization, wantOrg) {
		return nil, nil, fmt.Errorf("package signed by %q (%s), not %s", res.Signer, res.Organization, wantOrg)
	}
	data, err := read(member, max)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyBlocks(bm, member, data); err != nil {
		return nil, nil, err
	}
	return data, res, nil
}

// verifyBlocks checks data against the block map entry for member.
func verifyBlocks(blockMap []byte, member string, data []byte) error {
	var m msixBlockMap
	if err := xml.Unmarshal(blockMap, &m); err != nil {
		return fmt.Errorf("block map: %w", err)
	}
	if m.HashMethod != blockMapSHA256 {
		return fmt.Errorf("block map: hash method %q is not SHA-256", m.HashMethod)
	}
	name := strings.ReplaceAll(member, "/", `\`)
	found := -1
	for i, f := range m.Files {
		if f.Name == name {
			if found >= 0 {
				return fmt.Errorf("block map lists %s twice", member)
			}
			found = i
		}
	}
	if found < 0 {
		return fmt.Errorf("block map does not list %s", member)
	}
	f := m.Files[found]
	if f.Size != int64(len(data)) {
		return fmt.Errorf("%s is %d bytes, the signed block map says %d", member, len(data), f.Size)
	}
	if want := (len(data) + msixBlockSize - 1) / msixBlockSize; len(f.Blocks) != want {
		return fmt.Errorf("block map lists %d blocks for %s, want %d", len(f.Blocks), member, want)
	}
	for i, b := range f.Blocks {
		want, err := base64.StdEncoding.DecodeString(b.Hash)
		if err != nil || len(want) != sha256.Size {
			return fmt.Errorf("block map: block %d of %s: bad hash", i, member)
		}
		end := min((i+1)*msixBlockSize, len(data))
		got := sha256.Sum256(data[i*msixBlockSize : end])
		if !bytes.Equal(got[:], want) {
			return fmt.Errorf("%s block %d does not match the signed block map (modified)", member, i)
		}
	}
	return nil
}
