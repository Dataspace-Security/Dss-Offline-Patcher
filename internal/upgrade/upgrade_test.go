package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"offpatch/internal/manifest"
)

type fakeRelease struct {
	version string
	files   map[string][]byte // name → body under /releases/download/v<version>/
	signed  bool
}

func tarball(t *testing.T, entries map[string]string, extra func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range entries {
		mode := int64(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	if extra != nil {
		extra(tw)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func release(t *testing.T, priv ed25519.PrivateKey, v, arch string, tgz []byte) *fakeRelease {
	name := "offpatch-" + v + "-linux-" + arch + ".tar.gz"
	sum := sha256.Sum256(tgz)
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	return &fakeRelease{version: v, signed: true, files: map[string][]byte{
		name:                 tgz,
		sumsName(v):          sums,
		sumsName(v) + ".sig": []byte(manifest.Sign(priv, sums) + "\n"),
	}}
}

func serve(t *testing.T, rel *fakeRelease) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/x/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		assets := []map[string]string{}
		for n := range rel.files {
			if strings.HasSuffix(n, ".sig") && !rel.signed {
				continue
			}
			assets = append(assets, map[string]string{"name": n})
		}
		json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + rel.version, "html_url": "https://github.com/" + Repo + "/releases/tag/v" + rel.version,
			"published_at": "2026-12-01T10:00:00Z", "body": "notes", "assets": assets})
	})
	mux.HandleFunc("GET /dl/{tag}/{name}", func(w http.ResponseWriter, r *http.Request) {
		b, ok := rel.files[r.PathValue("name")]
		if r.PathValue("tag") != "v"+rel.version || !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type fixture struct {
	h         *Helper
	reqDir    string
	installed string // dir the installer ran in ("" = not run)
	// fakes for the checks: version the new pmserver reports, checks that
	// fail ("before:Migrations"), units that do not come back
	version string
	fail    map[string]bool
	down    map[string]bool
	// installErr: the installer exits with an error; afterwards the
	// installed version is f.version unless fail["after:version"].
	installErr error
	ran        []string // preflight runs: "<phase> <bin>"
}

func newFixture(t *testing.T, srv *httptest.Server, pub ed25519.PublicKey) *fixture {
	f := &fixture{reqDir: t.TempDir()}
	state := t.TempDir()
	f.h = &Helper{HTTP: srv.Client(), API: srv.URL + "/repos/x", Download: srv.URL + "/dl", StateDir: state,
		RequestPath: filepath.Join(f.reqDir, RequestFile), Current: "0.10.24", Arch: "amd64", Keys: []ed25519.PublicKey{pub},
		Now: func() time.Time { return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC) },
		Install: func(_ context.Context, dir string, log io.Writer) error {
			b, err := os.ReadFile(filepath.Join(dir, "install-ubuntu.sh"))
			if err != nil || !strings.Contains(string(b), "installer") {
				t.Errorf("installer not unpacked: %v", err)
			}
			f.installed = dir
			io.WriteString(log, "\x1b[1;32m  ✔ installed\x1b[0m\n")
			return f.installErr
		},
		InstalledBin: "/opt/offpatch/bin/pmserver", ConfigPath: "/etc/offpatch/pmserver.json", UnitWait: time.Millisecond,
		Preflight: func(_ context.Context, bin, phase string, _ io.Writer) (*PreflightReport, error) {
			f.ran = append(f.ran, phase+" "+bin)
			rep := &PreflightReport{Version: f.version}
			for _, n := range []string{"Settings (pmserver.json)", "Migrations", "Audit chain"} {
				r := CheckOK
				if f.fail[phase+":"+n] {
					r = CheckFail
				}
				rep.Checks = append(rep.Checks, Check{Phase: phase, Name: n, Result: r})
			}
			return rep, nil
		},
		ActiveUnits: func(context.Context) ([]string, error) {
			return []string{"offpatch-server.service", "offpatch-backup.timer"}, nil
		},
		UnitActive: func(_ context.Context, u string) bool { return !f.down[u] },
		InstalledVersion: func(context.Context) (string, error) {
			if f.fail["after:version"] {
				return "0.10.24", nil
			}
			return f.version, nil
		},
	}
	f.version, f.fail, f.down = "0.10.25", map[string]bool{}, map[string]bool{}
	return f
}

func (f *fixture) run(t *testing.T, id, action, version string) *Status {
	t.Helper()
	if err := WriteRequest(f.reqDir, Request{ID: id, Action: action, Version: version, By: "vendor@example.test", At: "2026-12-01T12:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	f.h.Run(context.Background())
	st, err := ReadStatus(f.h.StateDir)
	if err != nil || st == nil {
		t.Fatalf("status: %v %v", st, err)
	}
	return st
}

func goodTarball(t *testing.T, v string) []byte {
	top := "offpatch-" + v + "-linux-amd64/"
	return tarball(t, map[string]string{top + "install-ubuntu.sh": "#!/bin/bash\n# installer\n", top + "VERSION": v + "\n", top + "bin/linux-amd64/pmserver": "bin"}, nil)
}

func TestCheckAndApply(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	rel := release(t, priv, "0.10.25", "amd64", goodTarball(t, "0.10.25"))
	f := newFixture(t, serve(t, rel), pub)

	st := f.run(t, "req-check-1", ActionCheck, "")
	if st.State != StateChecked || st.Latest == nil || st.Latest.Version != "0.10.25" || !st.Latest.Signed || !strings.Contains(st.Message, "available") {
		t.Fatalf("check: %+v %+v", st, st.Latest)
	}
	st = f.run(t, "req-apply-1", ActionApply, "0.10.25")
	if st.State != StateDone || f.installed == "" || st.Latest == nil || len(st.Checks) != 3+2+3 || Failed(st.Checks) != 0 {
		t.Fatalf("apply: %+v (installed in %q)", st, f.installed)
	}
	logTail, _ := ReadLogTail(f.h.StateDir, 1<<20)
	if !strings.Contains(logTail, "release signature verified") || !strings.Contains(logTail, "✔ installed") || strings.Contains(logTail, "\x1b[") {
		t.Fatalf("log: %q", logTail)
	}
	if _, err := os.Stat(filepath.Join(f.h.StateDir, "work")); !os.IsNotExist(err) {
		t.Fatal("work directory left behind")
	}
	// The same request again (a spurious trigger) does nothing.
	f.installed = ""
	f.h.Run(context.Background())
	if f.installed != "" {
		t.Fatal("a handled request ran again")
	}
	// Up to date once installed.
	f.h.Current = "0.10.25"
	if st = f.run(t, "req-check-2", ActionCheck, ""); !strings.Contains(st.Message, "up to date") {
		t.Fatal(st.Message)
	}
}

func TestApplyRefusals(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	cases := []struct {
		name, want string
		rel        func() *fakeRelease
		version    string
	}{
		{"other key", "does not verify", func() *fakeRelease { return release(t, other, "0.10.25", "amd64", goodTarball(t, "0.10.25")) }, "0.10.25"},
		{"tampered tarball", "SHA-256 check", func() *fakeRelease {
			r := release(t, priv, "0.10.25", "amd64", goodTarball(t, "0.10.25"))
			r.files["offpatch-0.10.25-linux-amd64.tar.gz"] = goodTarball(t, "0.10.26")
			return r
		}, "0.10.25"},
		{"path traversal", "unexpected path", func() *fakeRelease {
			return release(t, priv, "0.10.25", "amd64", tarball(t, map[string]string{"offpatch-0.10.25-linux-amd64/VERSION": "0.10.25", "offpatch-0.10.25-linux-amd64/../../evil": "x"}, nil))
		}, "0.10.25"},
		{"symlink", "unexpected entry type", func() *fakeRelease {
			return release(t, priv, "0.10.25", "amd64", tarball(t, map[string]string{"offpatch-0.10.25-linux-amd64/VERSION": "0.10.25"}, func(tw *tar.Writer) {
				tw.WriteHeader(&tar.Header{Name: "offpatch-0.10.25-linux-amd64/install-ubuntu.sh", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"})
			}))
		}, "0.10.25"},
		{"wrong VERSION", "does not contain release", func() *fakeRelease {
			return release(t, priv, "0.10.25", "amd64", tarball(t, map[string]string{"offpatch-0.10.25-linux-amd64/VERSION": "0.10.99", "offpatch-0.10.25-linux-amd64/install-ubuntu.sh": "installer"}, nil))
		}, "0.10.25"},
		{"downgrade", "not newer", func() *fakeRelease { return release(t, priv, "0.10.20", "amd64", goodTarball(t, "0.10.20")) }, "0.10.20"},
		{"no build for this CPU", "no entry", func() *fakeRelease { return release(t, priv, "0.10.25", "arm64", goodTarball(t, "0.10.25")) }, "0.10.25"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, serve(t, c.rel()), pub)
			st := f.run(t, "req-apply-"+strings.ReplaceAll(c.name, " ", "-"), ActionApply, c.version)
			if st.State != StateFailed || !strings.Contains(st.Message, c.want) || f.installed != "" {
				t.Fatalf("got %s %q (installed %q), want failure with %q", st.State, st.Message, f.installed, c.want)
			}
		})
	}
}

func TestRequestIsUntrusted(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(`{"id":"aaaaaaaaaa","action":"check","by":"x","at":"y"}`), 0o600)
	os.Symlink(secret, filepath.Join(dir, RequestFile))
	if _, err := ReadRequest(filepath.Join(dir, RequestFile)); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlinked request accepted: %v", err)
	}
	for _, body := range []string{
		`{"id":"aaaaaaaaaa","action":"apply","version":"0.10.25; rm -rf /","by":"x","at":"y"}`,
		`{"id":"aaaaaaaaaa","action":"shell","by":"x","at":"y"}`,
		`{"id":"../../x","action":"check","by":"x","at":"y"}`,
		`{"id":"aaaaaaaaaa","action":"check","by":"x","at":"y","url":"https://evil"}`,
	} {
		p := filepath.Join(t.TempDir(), RequestFile)
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := ReadRequest(p); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.10.25", "0.10.24", true}, {"0.10.24", "0.10.25", false}, {"0.11", "0.10.99", true}, {"0.10.24", "0.10.24", false}, {"1.0.0", "dev", true}, {"dev", "0.1", false}, {"0.10.24.1", "0.10.24", true}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
	if len(ReleaseKeys()) == 0 {
		t.Fatal("no pinned release key")
	}
}

func TestApplyChecks(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	rel := release(t, priv, "0.10.25", "amd64", goodTarball(t, "0.10.25"))
	for _, c := range []struct {
		name      string
		setup     func(*fixture)
		state     string
		installed bool
		want      string
	}{
		{"all pass", func(*fixture) {}, StateDone, true, "all checks passed"},
		{"migration fails on the copy", func(f *fixture) { f.fail["before:Migrations"] = true }, StateFailed, false, "nothing was changed"},
		{"release binary reports another version", func(f *fixture) { f.version = "0.10.26" }, StateFailed, false, "nothing was changed"},
		{"service does not come back", func(f *fixture) { f.down["offpatch-backup.timer"] = true }, StateAttention, true, "Services"},
		{"wrong version installed", func(f *fixture) { f.fail["after:version"] = true }, StateAttention, true, "Installed version"},
		{"database check fails after", func(f *fixture) { f.fail["after:Audit chain"] = true }, StateAttention, true, "runbook 06"},
		{"installer fails after the new server started", func(f *fixture) { f.installErr = errors.New("exit status 1") }, StateAttention, true, "is installed and running, but the installer reported an error"},
		{"installer fails and puts the previous version back", func(f *fixture) {
			f.installErr = errors.New("exit status 1")
			f.fail["after:version"] = true
		}, StateFailed, true, "the previous version 0.10.24 is still installed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, serve(t, rel), pub)
			c.setup(f)
			st := f.run(t, "req-"+strings.ReplaceAll(c.name, " ", "-"), ActionApply, "0.10.25")
			if st.State != c.state || (f.installed != "") != c.installed || !strings.Contains(st.Message, c.want) {
				t.Fatalf("got %s %q (installed %v), want %s with %q", st.State, st.Message, f.installed != "", c.state, c.want)
			}
			if len(st.Checks) == 0 || !strings.HasSuffix(f.ran[0], filepath.Join("bin", "linux-amd64", "pmserver")) || !strings.HasPrefix(f.ran[0], "before ") {
				t.Fatalf("checks %v, preflight runs %v", st.Checks, f.ran)
			}
			if c.installed && st.State != StateFailed && (len(f.ran) != 2 || f.ran[1] != "after /opt/offpatch/bin/pmserver") {
				t.Fatalf("after-install checks not run with the installed binary: %v", f.ran)
			}
		})
	}
}
