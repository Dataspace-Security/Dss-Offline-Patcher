package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"offpatch/internal/manifest"
	"offpatch/internal/store"
	"offpatch/internal/upgrade"
)

func preflightServer(t *testing.T) (cfgPath, dataDir string) {
	t.Helper()
	dir := t.TempDir()
	pub, _, _ := manifest.GenerateKey()
	dataDir = filepath.Join(dir, "data")
	os.MkdirAll(dataDir, 0o750)
	cfg := fmt.Sprintf(`{"insecure_http": true, "data_dir": %q, "trusted_keys":[{"public_key": %q, "sources":["s"]}]}`, dataDir, manifest.EncodePublic(pub))
	cfgPath = filepath.Join(dir, "pmserver.json")
	os.WriteFile(cfgPath, []byte(cfg), 0o600)
	st, err := store.Open(filepath.Join(dataDir, "pm.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.Audit(context.Background(), store.Ev{Actor: "test", Action: "test.event", ObjectType: "x", ObjectID: "1"})
	st.Close()
	return cfgPath, dataDir
}

func runPreflightJSON(t *testing.T, cfgPath string) (upgrade.PreflightReport, error) {
	t.Helper()
	var out bytes.Buffer
	work := filepath.Join(t.TempDir(), "work")
	err := preflightCmd([]string{"-config", cfgPath, "-work", work, "-json"}, &out)
	var rep upgrade.PreflightReport
	if jerr := json.Unmarshal(out.Bytes(), &rep); jerr != nil {
		t.Fatalf("report: %v (%s)", jerr, out.String())
	}
	if _, serr := os.Stat(work); !os.IsNotExist(serr) {
		t.Fatal("the database copy was left behind")
	}
	return rep, err
}

func check(rep upgrade.PreflightReport, name string) upgrade.Check {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	return upgrade.Check{}
}

func TestPreflight(t *testing.T) {
	cfgPath, dataDir := preflightServer(t)
	live := filepath.Join(dataDir, "pm.db")

	rep, err := runPreflightJSON(t, cfgPath)
	if err != nil || upgrade.Failed(rep.Checks) != 0 {
		t.Fatalf("fresh database: %v %+v", err, rep.Checks)
	}
	for _, n := range []string{"Settings (pmserver.json)", "Database copy", "Database integrity (before migrations)", "Migrations", "Database integrity (after migrations)", "Audit chain", "Data reads"} {
		if c := check(rep, n); c.Result != upgrade.CheckOK {
			t.Errorf("%s: %+v", n, c)
		}
	}
	if d := check(rep, "Migrations").Detail; !strings.Contains(d, "already up to date") {
		t.Errorf("migrations on a current database: %q", d)
	}

	// A database from an older release (a column a migration adds is
	// missing): the copy is migrated, the live database is not touched.
	db, err := sql.Open("sqlite", "file:"+live)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE endpoints DROP COLUMN retired_reason`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	rep, err = runPreflightJSON(t, cfgPath)
	if err != nil || !strings.Contains(check(rep, "Migrations").Detail, "1 schema changes applied") {
		t.Fatalf("older database: %v %+v", err, check(rep, "Migrations"))
	}
	objs, _ := store.SchemaObjects(context.Background(), live)
	if strings.Contains(objs["table endpoints"], "retired_reason") {
		t.Fatal("preflight migrated the LIVE database")
	}

	// A damaged database fails the checks (exit status 2).
	b, _ := os.ReadFile(live)
	for i := 4096; i < len(b) && i < 4096*6; i++ {
		b[i] = 0xA5
	}
	os.WriteFile(live, b, 0o600)
	os.Remove(live + "-wal")
	os.Remove(live + "-shm")
	rep, err = runPreflightJSON(t, cfgPath)
	if !errors.Is(err, errPreflightFailed) || upgrade.Failed(rep.Checks) == 0 {
		t.Fatalf("damaged database passed: %v %+v", err, rep.Checks)
	}

	// Settings this binary cannot read: refused before anything else.
	os.WriteFile(cfgPath, []byte(`{"data_dir": "x", "no_such_key": 1}`), 0o600)
	rep, err = runPreflightJSON(t, cfgPath)
	if !errors.Is(err, errPreflightFailed) || check(rep, "Settings (pmserver.json)").Result != upgrade.CheckFail || len(rep.Checks) != 1 {
		t.Fatalf("bad settings: %v %+v", err, rep.Checks)
	}
}
