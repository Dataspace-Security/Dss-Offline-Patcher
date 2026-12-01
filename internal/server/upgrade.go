package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"offpatch/internal/store"
	"offpatch/internal/upgrade"
)

// One-click server upgrade (Settings > Server, super admin). pmserver has no
// internet and no root: it only writes a request file; the root helper
// (internal/upgrade, offpatch-upgrade.service) does the work and reports in
// its status file, which is read back here.

const (
	upgradeLogTail = 24 << 10
	// upgradeStall: a request the helper has not picked up by then is
	// reported as not answered (path unit missing or stopped).
	upgradeStall = 2 * time.Minute
	auditedFile  = "audited"
)

var (
	upgradeMu sync.Mutex // the audited-outcome marker
	// upgradeReqMu: one request is checked and written at a time (two super
	// admins clicking together must not overwrite each other's request).
	upgradeReqMu sync.Mutex
)

// upgradeCheckEvery: the least time between two requests (each starts the
// root helper; the path unit refuses bursts).
const upgradeCheckEvery = 20 * time.Second

func (s *Server) upgradeDirs() (reqDir, stateDir string) {
	stateDir = s.cfg.UpgradeStateDir
	if stateDir == "" {
		stateDir = upgrade.DefaultStateDir
	}
	return filepath.Join(stateDir, upgrade.RequestDir), stateDir
}

type upgradeView struct {
	Available bool            `json:"available"`
	Reason    string          `json:"reason,omitempty"`
	Current   string          `json:"current"`
	RepoURL   string          `json:"repo_url"`
	Status    *upgrade.Status `json:"status"`
	// Queued: a request was written and the helper has not answered yet.
	Queued *upgrade.Request `json:"queued,omitempty"`
	// Stalled: the queued request is older than upgradeStall.
	Stalled bool   `json:"stalled,omitempty"`
	Log     string `json:"log"`
}

func (s *Server) upgradeState(ctx context.Context) (*upgradeView, error) {
	reqDir, stateDir := s.upgradeDirs()
	v := &upgradeView{Current: Version, RepoURL: "https://github.com/" + upgrade.Repo + "/releases"}
	v.Available = upgrade.Available(stateDir)
	if !v.Available {
		v.Reason = "one-click upgrade is not set up on this server: re-run install-ubuntu.sh once from this release or later (Ubuntu with systemd, role all or server)"
	}
	st, err := upgrade.ReadStatus(stateDir)
	if err != nil {
		return nil, err
	}
	if st != nil && st.Running() && s.upgradeAbandoned(st) {
		// The helper stopped mid-way (machine restarted): say so, and let a
		// new request go.
		c := *st
		c.State, c.Message = upgrade.StateFailed, "the upgrade helper stopped while "+st.State+" (machine restarted, or its time limit): the server may run either version (see Installed above) and the upgrade log; check again or run install-ubuntu.sh"
		st = &c
	}
	v.Status = st
	if r, err := upgrade.ReadRequest(filepath.Join(reqDir, upgrade.RequestFile)); err == nil && (st == nil || st.RequestID != r.ID) {
		v.Queued = r
		if at, err := time.Parse(time.RFC3339, r.At); err == nil && s.store.Now().Sub(at) > upgradeStall {
			v.Stalled = true
		}
	}
	if st != nil && st.Action == upgrade.ActionApply {
		v.Log, _ = upgrade.ReadLogTail(stateDir, upgradeLogTail)
	}
	s.auditUpgradeOutcome(ctx, reqDir, st)
	return v, nil
}

// auditUpgradeOutcome records the result of a finished upgrade once (the
// request was audited when it was made; the server that reads the result
// may be the new version).
func (s *Server) auditUpgradeOutcome(ctx context.Context, reqDir string, st *upgrade.Status) {
	if st == nil || st.Action != upgrade.ActionApply || st.RequestID == "" || (st.State != upgrade.StateDone && st.State != upgrade.StateFailed && st.State != upgrade.StateAttention) {
		return
	}
	upgradeMu.Lock()
	defer upgradeMu.Unlock()
	mark := filepath.Join(reqDir, auditedFile)
	if b, err := os.ReadFile(mark); err == nil && strings.TrimSpace(string(b)) == st.RequestID {
		return
	}
	// Was it asked for in the console (a super admin, audited)? A request
	// file written some other way bypassed that: recorded as an anomaly.
	requested := false
	if evs, err := s.store.ListAudit(ctx, store.AuditQuery{Action: "server.upgrade_requested", ObjectID: st.Target, Limit: 200}); err == nil {
		for _, e := range evs {
			if strings.Contains(string(e.Details), st.RequestID) {
				requested = true
				break
			}
		}
	}
	action := "server.upgraded"
	switch st.State {
	case upgrade.StateFailed:
		action = "server.upgrade_failed"
	case upgrade.StateAttention:
		action = "server.upgraded_with_problems" // installed; a check afterwards failed
	}
	failed := []string{}
	for _, c := range st.Checks {
		if c.Result == upgrade.CheckFail {
			failed = append(failed, c.Phase+": "+c.Name)
		}
	}
	s.store.Audit(ctx, store.Ev{Actor: "system:upgrade", Action: action, ObjectType: "server", ObjectID: st.Target, Failure: st.State != upgrade.StateDone,
		Details: map[string]any{"request_id": st.RequestID, "from": st.Current, "to": st.Target, "requested_by": st.By, "message": truncateRunes(st.Message, 1000), "running_version": Version,
			"checks": len(st.Checks), "failed_checks": failed, "requested_in_console": requested}})
	if !requested {
		s.store.Audit(ctx, store.Ev{Actor: "system:upgrade", Action: "server.upgrade_unrequested", ObjectType: "server", ObjectID: st.Target, Failure: true,
			Details: map[string]any{"request_id": st.RequestID, "claimed_requested_by": st.By,
				"note": "the upgrade helper ran a request with no matching server.upgrade_requested event: it was not made in the console"}})
	}
	if err := os.MkdirAll(reqDir, 0o750); err == nil {
		_ = os.WriteFile(mark, []byte(st.RequestID+"\n"), 0o640)
	}
}

// upgradeAbandoned: a status still "running" after the helper's own time
// limit (machine restarted mid-way, helper killed): a new request may go. A
// check takes seconds; an upgrade up to the helper's 120 min.
func (s *Server) upgradeAbandoned(st *upgrade.Status) bool {
	at, err := time.Parse(time.RFC3339, st.UpdatedAt)
	limit := 160 * time.Minute
	if st.State == upgrade.StateChecking {
		limit = 15 * time.Minute
	}
	return err != nil || s.store.Now().Sub(at) > limit
}

// UpgradeAuditLoop records finished upgrades in the audit trail even when
// nobody opens the console's upgrade card (at start, then every minute).
func (s *Server) UpgradeAuditLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.UpgradeAuditLoopOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// UpgradeAuditLoopOnce is one pass of UpgradeAuditLoop.
func (s *Server) UpgradeAuditLoopOnce(ctx context.Context) {
	reqDir, stateDir := s.upgradeDirs()
	if st, err := upgrade.ReadStatus(stateDir); err == nil {
		s.auditUpgradeOutcome(ctx, reqDir, st)
	}
}

func (s *Server) upgradeRecent(at string) bool {
	t, err := time.Parse(time.RFC3339, at)
	return err == nil && s.store.Now().Sub(t) < upgradeCheckEvery && s.store.Now().Sub(t) > -time.Minute
}

func (s *Server) getUpgrade(w http.ResponseWriter, r *http.Request) {
	v, err := s.upgradeState(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, 200, v)
}

type upgradeApplyBody struct {
	Version string `json:"version"`
}

func (s *Server) postUpgrade(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	var body upgradeApplyBody
	switch action {
	case upgrade.ActionCheck:
	case upgrade.ActionApply:
		if !decode(w, r, &body) {
			return
		}
	default:
		writeErr(w, 404, "unknown upgrade action")
		return
	}
	upgradeReqMu.Lock()
	defer upgradeReqMu.Unlock()
	v, err := s.upgradeState(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	switch {
	case !v.Available:
		writeErr(w, 409, v.Reason)
		return
	case v.Queued != nil && !v.Stalled, v.Status != nil && v.Status.Running():
		writeErr(w, 409, "the upgrade helper is still working on the previous request")
		return
	case v.Status != nil && s.upgradeRecent(v.Status.StartedAt):
		writeErr(w, 429, "the last request was a moment ago: try again in a few seconds")
		return
	}
	if action == upgrade.ActionApply {
		lt := (*upgrade.Release)(nil)
		if v.Status != nil {
			lt = v.Status.Latest
		}
		switch {
		case !upgrade.ValidVersion(body.Version):
			writeErr(w, 400, "version: a release number such as 0.10.25")
			return
		case lt == nil || lt.Version != body.Version:
			writeErr(w, 409, "check for updates first: "+body.Version+" is not the newest release the last check found")
			return
		case !lt.Signed:
			writeErr(w, 409, body.Version+" is not signed: install it with install-ubuntu.sh")
			return
		case !upgrade.Newer(body.Version, Version):
			writeErr(w, 409, body.Version+" is not newer than the installed "+Version)
			return
		}
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		s.fail(w, err)
		return
	}
	p := r.Context().Value(keyPrincipal).(*principal)
	req := upgrade.Request{ID: hex.EncodeToString(id), Action: action, Version: body.Version, By: p.User, At: s.store.Now().UTC().Format(time.RFC3339)}
	reqDir, _ := s.upgradeDirs()
	upgradeMu.Lock()
	err = os.MkdirAll(reqDir, 0o750)
	if err == nil {
		err = upgrade.WriteRequest(reqDir, req)
	}
	upgradeMu.Unlock()
	ev := store.Ev{Actor: actor(r), Action: "server.upgrade_check", ObjectType: "server", ObjectID: Version, Failure: err != nil,
		Details: map[string]any{"request_id": req.ID}}
	if action == upgrade.ActionApply {
		ev.Action, ev.ObjectID = "server.upgrade_requested", body.Version
		ev.Details["from"], ev.Details["to"] = Version, body.Version
	}
	if err != nil {
		ev.Details["error"] = truncateRunes(err.Error(), 500)
	}
	s.store.Audit(r.Context(), ev)
	if err != nil {
		s.fail(w, errors.New("writing the upgrade request: "+err.Error()))
		return
	}
	v.Queued, v.Stalled = &req, false
	writeJSON(w, 202, v)
}
