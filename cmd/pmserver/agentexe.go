package main

import (
	"flag"
	"fmt"
	"os"

	"offpatch/internal/peimage"
)

// checkAgentExe: the bank signed pmagent.exe with its own code-signing
// certificate (on-premises, e.g. its internal CA) so endpoint security
// trusts the publisher. Before the installer offers that copy to the PCs,
// it must be exactly the program that was built, only signed.
func checkAgentExe(args []string) error {
	fs := flag.NewFlagSet("check-agent-exe", flag.ExitOnError)
	built := fs.String("built", "", "pmagent.exe as built for this release")
	signed := fs.String("signed", "", "the same pmagent.exe, signed by the bank")
	fs.Parse(args)
	if *built == "" || *signed == "" {
		return fmt.Errorf("usage: pmserver check-agent-exe -built pmagent.exe -signed pmagent-signed.exe")
	}
	a, err := os.ReadFile(*built)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*signed)
	if err != nil {
		return err
	}
	if err := peimage.SameProgram(a, b); err != nil {
		return fmt.Errorf("%s: %w", *signed, err)
	}
	who := peimage.Signer(b)
	if who == "" {
		who = "(signer not readable)"
	}
	fmt.Printf("same program as the built pmagent.exe, signed by %s\n", who)
	return nil
}
