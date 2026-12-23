package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// Zip Slip: an entry that would land outside the destination is refused.
func TestUnpackRefusesEscapingEntries(t *testing.T) {
	for _, name := range []string{"../evil", "rel/../../evil", "/etc/evil", "rel/../../../tmp/evil", "other/x"} {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
		tw.Write([]byte("x"))
		tw.Close()
		zw.Close()
		dir := t.TempDir()
		tgz := filepath.Join(dir, "r.tar.gz")
		os.WriteFile(tgz, buf.Bytes(), 0o600)
		dst := filepath.Join(dir, "out")
		os.MkdirAll(dst, 0o755)
		if err := unpack(tgz, dst, "rel"); err == nil {
			t.Errorf("%q: unpacked", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
			t.Fatalf("%q: wrote outside the destination", name)
		}
	}
}
