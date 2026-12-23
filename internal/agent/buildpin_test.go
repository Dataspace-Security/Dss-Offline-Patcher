package agent

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// One agent version must mean one agent binary.
//
// Antivirus reputation is per file, and a hash exception is the only kind
// Trend Micro's machine-learning detections accept at all. An agent whose
// bytes change at every release is therefore a brand-new unknown file each
// time: it earns no standing, and whatever the bank excepted last month stops
// matching. Between 0.10.31 and 0.10.32 nothing about the agent changed, yet
// its hash did -- Go stamps the commit (vcs.revision, vcs.time,
// vcs.modified) into every binary it builds, and the toolchain had moved from
// go1.27.4 to go1.27.5.
//
// So the two places that build the agent keep the commit out, and go.mod
// pins the toolchain. These are easy to undo by accident while editing a
// build script, and nothing else would notice until a release had shipped, so
// they are checked here.
func TestAgentBuildIsPinned(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// scripts/dist.sh: the released agent, built by build_agent.
	dist := read("scripts/dist.sh")
	buildAgent := regexp.MustCompile(`(?m)^build_agent\(\).*$`).FindString(dist)
	if buildAgent == "" {
		t.Fatal("scripts/dist.sh no longer defines build_agent(); the agent must not be built by the general build()")
	}
	if !strings.Contains(buildAgent, "-buildvcs=false") {
		t.Errorf("scripts/dist.sh build_agent() must pass -buildvcs=false, or every commit changes the agent:\n%s", buildAgent)
	}
	if !strings.Contains(buildAgent, "-trimpath") {
		t.Errorf("scripts/dist.sh build_agent() must pass -trimpath:\n%s", buildAgent)
	}
	// The server's VERSION changes at every release and the agent does not
	// even link internal/server; keep it out of the agent's build.
	if strings.Contains(buildAgent, "internal/server.Version") {
		t.Errorf("the agent must not be stamped with the server's VERSION:\n%s", buildAgent)
	}
	if regexp.MustCompile(`(?m)^\s*build (windows|linux|darwin) \S+ "\$agents`).MatchString(dist) {
		t.Error("scripts/dist.sh still builds an agent-dist binary with build(); use build_agent()")
	}

	// install-ubuntu.sh builds the same binaries from source when a server
	// is installed from a git checkout rather than the release tarball.
	installer := read("install-ubuntu.sh")
	srcBuild := regexp.MustCompile(`(?m)^.*\bbuild\b.*\./cmd/pmagent.*$`).FindAllString(installer, -1)
	if len(srcBuild) == 0 {
		t.Fatal("install-ubuntu.sh no longer builds cmd/pmagent")
	}
	for _, line := range srcBuild {
		if !strings.Contains(line, "-buildvcs=false") {
			t.Errorf("install-ubuntu.sh builds the agent without -buildvcs=false:\n%s", strings.TrimSpace(line))
		}
	}

	// .github/workflows/sign-agent.yml signs pmagent.exe for the release; dist.sh
	// packs that copy only if it is the very program dist.sh builds. So the
	// workflow must build it through dist.sh (AGENT_EXE_ONLY) and never with
	// its own go build, which would drift from build_agent().
	if !strings.Contains(dist, "AGENT_EXE_ONLY") || !regexp.MustCompile(`(?m)^build_agent_exe\(\)`).MatchString(dist) {
		t.Error("scripts/dist.sh must build pmagent.exe in build_agent_exe() and offer AGENT_EXE_ONLY to the signing workflow")
	}
	wf := read(".github/workflows/sign-agent.yml")
	if !strings.Contains(wf, "AGENT_EXE_ONLY=") || !strings.Contains(wf, "scripts/dist.sh") {
		t.Error("sign-agent.yml must build pmagent.exe with AGENT_EXE_ONLY=... scripts/dist.sh")
	}
	if regexp.MustCompile(`go build[^\n]*cmd/pmagent`).MatchString(wf) {
		t.Error("sign-agent.yml builds pmagent itself; it must use scripts/dist.sh (AGENT_EXE_ONLY)")
	}
	// The job that can sign with the company's key builds from this commit only
	// (no restored build cache) and runs third-party actions by commit SHA.
	if regexp.MustCompile(`(?m)^\s*cache:\s*true`).MatchString(wf) {
		t.Error("sign-agent.yml must not restore a build cache in the signing job (cache: false)")
	}
	action := read(".github/actions/azure-key-vault-signing/action.yml")
	for _, src := range []string{wf, action} {
		for _, m := range regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`).FindAllStringSubmatch(src, -1) {
			if strings.HasPrefix(m[1], "./") {
				continue
			}
			if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(m[1]) {
				t.Errorf("signing workflow action %s is not pinned to a commit SHA", m[1])
			}
		}
	}

	// go.mod: the toolchain, the last thing that can change the bytes.
	if !regexp.MustCompile(`(?m)^toolchain go1\.\d+(\.\d+)?$`).MatchString(read("go.mod")) {
		t.Error("go.mod must pin a toolchain, or a new Go release changes the agent on its own")
	}
}
