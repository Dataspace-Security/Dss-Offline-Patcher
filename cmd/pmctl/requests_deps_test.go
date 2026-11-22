package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/acqrequest"
	"offpatch/internal/acqstatus"
	"offpatch/internal/acquire/acquiretest"
	"offpatch/internal/manifest"
)

// B2 (OpenSSL): winget Dependencies are not installed automatically. The
// run warns, and the request item's result names them so the console row
// can say so; the package is still fetched (MSI, as on the endpoints).
func TestAutoRequestWingetDependencies(t *testing.T) {
	stubAuthenticode(t)
	srv := acquiretest.New(t, "../../internal/acquire/testdata", acquiretest.Payload(50_000))
	wingetFixtures(t, srv, "s/ShiningLight/OpenSSL/Light/3.6.2/ShiningLight.OpenSSL.Light.installer.yaml")

	oldHTTP, oldNow := autoHTTP, autoNow
	autoHTTP = func() *http.Client { return srv.Client() }
	autoNow = func() time.Time { return time.Date(2026, 10, 17, 3, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { autoHTTP, autoNow = oldHTTP, oldNow })

	dir := t.TempDir()
	_, priv, _ := manifest.GenerateKey()
	os.WriteFile(filepath.Join(dir, "bundle.key"), manifest.EncodePrivate(priv), 0o600)
	os.MkdirAll(filepath.Join(dir, "diode"), 0o750)
	cfg := fmt.Sprintf(`{"work_dir": "work", "key": "bundle.key", "source": "acq-zone-1",
	  "send": {"via": "dropdir", "to": "diode"}, "requests": "requests",
	  "catalog_url": %q, "msrc_url": %q, "winget_manifests_url": %q}`, srv.URL, srv.URL, srv.URL+"/vendor/manifests")
	cfgPath := filepath.Join(dir, "acquire.json")
	os.WriteFile(cfgPath, []byte(cfg), 0o600)
	writeRequest(t, filepath.Join(dir, "requests"), "acq-request-ossl.json", acqrequest.Request{Apps: []acqrequest.App{{
		WingetID: "ShiningLight.OpenSSL.Light", Name: "OpenSSL 3.6.2 Light (64-bit)", Version: "3.6.2", Architectures: []string{"x64"}, Endpoints: 1,
		Installed: []acqrequest.Installed{{ProductCode: "{7E4C9A2B-5D1F-4B83-A6E0-2F9C3D8B1A54}", Name: "OpenSSL 3.6.1 Light (64-bit)", Version: "3.6.1", Installer: "msi"}},
	}}})

	rep, err := runAuto(context.Background(), cfgPath, false)
	if err != nil || !rep.Sent || len(rep.Failures) != 0 || len(rep.New) != 1 {
		t.Fatalf("run: %v %+v", err, rep)
	}
	if w := strings.Join(rep.Warnings, "\n"); !strings.Contains(w, "needs Microsoft.VCRedist.2015+.x64 installed first") {
		t.Errorf("no dependency warning in:\n%s", w)
	}
	var it *acqstatus.ItemResult
	for i := range rep.Items {
		if rep.Items[i].Key == "ShiningLight.OpenSSL.Light" {
			it = &rep.Items[i]
		}
	}
	if it == nil || it.Result != acqstatus.ItemFetched || !strings.Contains(it.Reason, "Microsoft.VCRedist.2015+.x64") {
		t.Fatalf("item: %+v", it)
	}
}
