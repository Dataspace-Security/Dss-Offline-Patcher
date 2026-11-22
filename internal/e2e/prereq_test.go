package e2e

import (
	"testing"

	"offpatch/internal/agent"
	"offpatch/internal/manifest"
	"offpatch/internal/store"
)

// B3 cause 2, end to end: deploying a cumulative update whose checkpoint is
// an approved package brings the checkpoint along as a linked deployment;
// a simulated endpoint installs the checkpoint first, then the update, and
// both verify, with nobody deploying the checkpoint by hand.
func TestCumulativeUpdateDeploysItsCheckpoint(t *testing.T) {
	e := newEnv(t)
	cp := msuPkg("KB5000951-x64", "KB5000951")
	lcu := msuPkg("KB5000952-x64", "KB5000952")
	lcu.Prerequisites = []string{"KB5000951"}
	e.intakeApproved(map[string]manifest.Package{cp.PackageID: cp, lcu.PackageID: lcu}, 1)
	a := e.enroll("pc-lcu", []string{"pilot"}, agent.SimConfig{})
	d := e.deploy(store.NewDeployment{PackageID: lcu.PackageID, Name: "November CU", Rings: []store.Ring{{Name: "pilot", Groups: []string{"pilot"}}}})
	if len(d.PrereqDeployments) != 1 {
		t.Fatalf("checkpoint deployment not created: %+v", d.PrereqDeployments)
	}
	cpDep := d.PrereqDeployments[0]
	if c := e.deployment(cpDep); c.PrereqOf != d.DeploymentID || c.PackageID != cp.PackageID {
		t.Fatalf("checkpoint deployment: %+v", c.Deployment)
	}
	for i := 0; i < 4; i++ {
		e.cycle(a)
	}
	if s := targetState(e.deployment(cpDep), a.id); s != "verified" {
		t.Fatalf("checkpoint: %s", s)
	}
	if s := targetState(e.deployment(d.DeploymentID), a.id); s != "verified" {
		t.Fatalf("cumulative update after its checkpoint: %s", s)
	}
}
