package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"offpatch/internal/server"
	"offpatch/internal/upgrade"
)

// upgradeHelperCmd is "pmserver upgrade-helper", run as root by
// offpatch-upgrade.service when the console asks for a check or an upgrade
// (offpatch-upgrade.path watches the request file).
func upgradeHelperCmd(args []string) error {
	fs := flag.NewFlagSet("upgrade-helper", flag.ExitOnError)
	req := fs.String("request", "", "request file written by pmserver (<state>/"+upgrade.RequestDir+"/"+upgrade.RequestFile+")")
	state := fs.String("state", upgrade.DefaultStateDir, "status, log and work directory (root-owned)")
	cfg := fs.String("config", "/etc/offpatch/pmserver.json", "server config (for the checks before and after an upgrade)")
	asUser := fs.String("as-user", "offpatch", "account the checks run as (the server's own account: root never parses its files)")
	fs.Parse(args)
	if *req == "" {
		return errors.New("-request is required")
	}
	if os.Geteuid() != 0 {
		return errors.New("upgrade-helper runs as root (offpatch-upgrade.service): it re-runs install-ubuntu.sh")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	h := upgrade.NewHelper(*req, *state, *cfg, server.Version)
	h.RunAs = *asUser
	return h.Run(ctx)
}
