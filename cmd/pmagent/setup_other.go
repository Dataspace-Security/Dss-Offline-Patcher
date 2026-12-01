//go:build !windows

package main

import (
	"fmt"
	"os"
)

// setupMain: the double-click setup is for Windows; Linux endpoints use
// install-ubuntu.sh --role agent, macOS the documented pmagent enroll steps.
func setupMain([]string) int {
	fmt.Fprintln(os.Stderr, "pmagent setup is for Windows; on Linux use install-ubuntu.sh --role agent (see the console's Agent setup page)")
	return 2
}
