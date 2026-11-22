package agent

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// When wusa refuses an .msu until Windows restarts (0x80070BC9), the
// restart flags the agent reads (rebootPending) are not always set. The
// agent then remembers the boot it saw the refusal in and reports a pending
// restart until the machine has booted again, so the server holds the
// update and asks for the restart instead of re-running wusa at every
// check-in. Kept in a file: an agent service restart is not a reboot.

func (a *Agent) restartWantedPath() string { return filepath.Join(a.dir, "restart-wanted") }

// markRestartWanted records that this boot needs a restart. Without a known
// boot time nothing is recorded (a reboot could not be told apart).
func (a *Agent) markRestartWanted() {
	boot, ok := a.bootTime()
	if !ok {
		return
	}
	if err := writeFileAtomic(a.restartWantedPath(), []byte(boot.UTC().Format(time.RFC3339)), 0o600); err != nil {
		a.log.Warn("could not record the restart wusa asked for", "err", err)
	}
}

// restartWanted reports whether a restart recorded by markRestartWanted is
// still outstanding (same boot), and forgets it once the machine rebooted.
func (a *Agent) restartWanted() bool {
	b, err := os.ReadFile(a.restartWantedPath())
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	boot, ok := a.bootTime()
	if err == nil && !ok {
		// The boot time could not be read this time: keep the record (and
		// the pending restart) rather than forget it on a transient error.
		return true
	}
	at, perr := time.Parse(time.RFC3339, string(b))
	if err == nil && perr == nil && sameBoot(at, boot) {
		return true
	}
	os.Remove(a.restartWantedPath()) // rebooted since (or unreadable record)
	return false
}

// sameBoot: two readings of the boot time are the same boot (the value is
// derived from uptime and drifts by a few seconds).
func sameBoot(a, b time.Time) bool {
	d := a.Sub(b)
	return d < time.Minute && d > -time.Minute
}
