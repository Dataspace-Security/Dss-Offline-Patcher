module offpatch

go 1.27.1

// Pinned so that one agent version means one pmagent.exe. The compiler and
// linker decide a binary's bytes, so a new Go release changes the agent even
// when nothing about the agent has, and an endpoint agent that is a new,
// unknown file at every release never earns any standing with antivirus (see
// scripts/dist.sh). Raising this is fine and expected for a Go security fix:
// raise internal/agent.Version with it, so the new bytes arrive as a new
// agent version rather than silently under the old one.
toolchain go1.27.5

require (
	filippo.io/age v1.3.2
	github.com/tc-hib/winres v0.3.1
	golang.org/x/sys v0.50.0
	modernc.org/sqlite v1.60.1
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/nfnt/resize v0.0.0-20180221191011-83c6a9932646 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/image v0.48.0 // indirect
	modernc.org/libc v1.77.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
