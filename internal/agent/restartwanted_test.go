package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Review follow-up: after wusa "restart first", the agent reports a pending
// restart until the machine has booted again, even when Windows' own
// restart flags are clear.
func TestRestartWantedUntilReboot(t *testing.T) {
	rc := &recorder{}
	srv := rc.server(t)
	boot := time.Now().Add(-time.Hour)
	p := &bootFake{fakePlat: &fakePlat{}, boot: boot}
	a := testAgent(t, p, srv)
	if a.restartWanted() {
		t.Fatal("nothing recorded")
	}
	a.markRestartWanted()
	p.set(func(b *bootFake) { b.boot = boot.Add(5 * time.Second) }) // boot time drifts a little
	if !a.restartWanted() {
		t.Fatal("same boot: restart still wanted")
	}
	if err := a.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	rc.mu.Lock()
	got := append([]bool(nil), rc.reboot...)
	rc.mu.Unlock()
	if len(got) != 1 || !got[0] {
		t.Fatalf("check-in must report a pending restart: %v", got)
	}
	// A failed boot-time read does not forget it (review fix).
	p.set(func(b *bootFake) { b.bootErr = errors.New("WMI busy") })
	if !a.restartWanted() {
		t.Fatal("forgotten on a boot-time read error")
	}
	p.set(func(b *bootFake) { b.bootErr = nil; b.boot = time.Now() }) // rebooted
	if a.restartWanted() || a.restartWanted() {
		t.Fatal("after the reboot it is forgotten")
	}
	// No boot time: nothing is recorded.
	b := testAgent(t, &fakePlat{}, srv)
	b.markRestartWanted()
	if b.restartWanted() {
		t.Fatal("recorded without a boot time")
	}
}
