//go:build !unix

package upgrade

import (
	"os"
	"os/exec"
)

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }

func runAs(*exec.Cmd, string) error { return nil }

func chownTo(string, string) error { return nil }

func chgrpTo(string, string) error { return nil }
