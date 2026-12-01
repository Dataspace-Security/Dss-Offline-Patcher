package e2e

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"offpatch/internal/agent"
	"offpatch/internal/manifest"
	"offpatch/internal/store"
)

// Cancelling (or pausing) a deployment while an endpoint downloads used to
// change nothing on the endpoint: it finished the download and installed
// (reported 1 Dec 2026). The server now answers the agent's progress
// heartbeat with "stop", which aborts the download and the install.
func TestHeartbeatStopsCancelledTarget(t *testing.T) {
	e := newEnv(t)
	a := e.enroll("pc-stop-01", []string{"pilot"}, agent.SimConfig{})
	if b := e.transferAndIntake(e.bundle(bundleOpts{seq: 1}, map[string]manifest.Package{"KB5009001-x64": msuPkg("KB5009001-x64", "KB5009001")},
		map[string]string{"KB5009001-x64": e.payload("cu.msu", "cumulative update")})); b.State != "validated" {
		t.Fatalf("bundle: %+v", b)
	}
	e.approve("KB5009001-x64")
	d := e.deploy(store.NewDeployment{PackageID: "KB5009001-x64", Name: "CU", Rings: []store.Ring{{Name: "pilot", Groups: []string{"pilot"}}}})
	type reply struct {
		Stop   bool   `json:"stop"`
		Reason string `json:"reason"`
	}
	hb := func() (int, reply) {
		t.Helper()
		var r reply
		prog := map[string]any{"deployment_id": d.DeploymentID, "package_id": "KB5009001-x64", "stage": "downloading", "pct": 11, "bytes_done": 11, "bytes_total": 100}
		body, _ := json.Marshal(map[string]any{"progress": prog})
		req, _ := http.NewRequest("POST", e.srv.URL+"/api/agent/heartbeat", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+a.secret)
		resp, err := e.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			json.NewDecoder(resp.Body).Decode(&r)
		}
		return resp.StatusCode, r
	}
	if code, r := hb(); code != 204 || r.Stop {
		t.Fatalf("active deployment: %d %+v", code, r)
	}
	act := func(action string) {
		t.Helper()
		if c := e.api("POST", "/api/deployments/"+d.DeploymentID+"/"+action, tokOperator, map[string]string{"reason": action + " for test"}, nil); c != 200 {
			t.Fatalf("%s: %d", action, c)
		}
	}
	act("pause")
	if code, r := hb(); code != 200 || !r.Stop || r.Reason != "deployment paused" {
		t.Fatalf("paused: %d %+v", code, r)
	}
	act("resume")
	if code, r := hb(); code != 204 || r.Stop {
		t.Fatalf("resumed: %d %+v", code, r)
	}
	act("cancel")
	if code, r := hb(); code != 200 || !r.Stop || r.Reason != "deployment cancelled" {
		t.Fatalf("cancelled: %d %+v", code, r)
	}
	// A heartbeat without progress (old agents, idle) is unchanged.
	if c := e.api("POST", "/api/agent/heartbeat", a.secret, nil, nil); c != 204 {
		t.Fatalf("plain heartbeat: %d", c)
	}
}
