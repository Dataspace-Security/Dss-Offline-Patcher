package server

import (
	"testing"

	"offpatch/internal/store"
)

func TestFillAgentOutdated(t *testing.T) {
	eps := []store.Endpoint{
		{EndpointID: "a", AgentVersion: "0.10.9"},   // behind
		{EndpointID: "b", AgentVersion: "0.10.10"},  // current
		{EndpointID: "c", AgentVersion: "0.10.11"},  // ahead (dev build)
		{EndpointID: "d", AgentVersion: ""},         // unknown (never checked in)
		{EndpointID: "e", AgentVersion: "0.9.0", RetiredAt: "2026-01-01T00:00:00Z"}, // retired
	}
	fillAgentOutdated(eps, "0.10.10")

	want := map[string]bool{"a": true, "b": false, "c": false, "d": false, "e": false}
	for _, e := range eps {
		if e.AgentOutdated != want[e.EndpointID] {
			t.Errorf("%s: AgentOutdated=%v, want %v", e.EndpointID, e.AgentOutdated, want[e.EndpointID])
		}
	}
	// Non-retired endpoints learn the latest; retired ones are left alone.
	for _, e := range eps {
		if e.RetiredAt == "" && e.AgentLatest != "0.10.10" {
			t.Errorf("%s: AgentLatest=%q, want 0.10.10", e.EndpointID, e.AgentLatest)
		}
		if e.RetiredAt != "" && e.AgentLatest != "" {
			t.Errorf("retired %s got AgentLatest=%q", e.EndpointID, e.AgentLatest)
		}
	}
}

func TestFillAgentOutdatedNoApprovedAgent(t *testing.T) {
	eps := []store.Endpoint{{EndpointID: "a", AgentVersion: "0.10.9"}}
	fillAgentOutdated(eps, "")
	if eps[0].AgentOutdated || eps[0].AgentLatest != "" {
		t.Fatalf("with no approved agent, nothing should be marked outdated: %+v", eps[0])
	}
}
