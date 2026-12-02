#!/usr/bin/env bash
# Build self-contained Linux release tarballs for the one-command install:
#   dist/offpatch-<version>-linux-<arch>.tar.gz
# Each holds install-ubuntu.sh, prebuilt pmserver/pmctl/pmagent, the agent
# binaries the console offers to endpoints (incl. pmagent.exe), VERSION, AGENT_VERSION and
# SHA256SUMS. On the target: tar xzf …; cd offpatch-*; sudo ./install-ubuntu.sh --role <role>
# The console (web/dist) must be built first (`make ui`); it is embedded in pmserver.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${VERSION:-$(tr -d ' \r\n' < VERSION 2>/dev/null)}
VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}
# Agent version: AGENT_VERSION env, else the default compiled into internal/agent (var Version).
# Written to AGENT_VERSION in the tarball; install-ubuntu.sh reads it (and never downgrades a
# local agent that has self-upgraded past it).
AGENT_VERSION=${AGENT_VERSION:-$(sed -n 's/^var Version = "\(.*\)"$/\1/p' internal/agent/agent.go | head -n 1)}
[ -n "$AGENT_VERSION" ] || { echo "cannot determine AGENT_VERSION" >&2; exit 1; }
[ -f web/dist/index.html ] || { echo "web/dist missing: run 'make ui' first" >&2; exit 1; }

export CGO_ENABLED=0
ldflags="-s -w -X offpatch/internal/agent.Version=$AGENT_VERSION -X offpatch/internal/server.Version=$VERSION"
build() { GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "$ldflags" -o "$3" "./cmd/$4"; }
# The Windows agent keeps its symbol table (no -s -w): a stripped Go program looks packed or
# obfuscated to antivirus machine-learning engines (Trend Micro TRX.XXPE false positive, RCA
# 2026-12-02). It costs a few MB.
winldflags="-X offpatch/internal/agent.Version=$AGENT_VERSION -X offpatch/internal/server.Version=$VERSION"
build_win_agent() { GOOS=windows GOARCH=$1 go build -trimpath -ldflags "$winldflags" -o "$2" ./cmd/pmagent; }

# Optional Authenticode signature on the Windows agent, so endpoint security (e.g. Trend Micro
# Apex One) can trust the publisher instead of a file path; unsigned, a program that runs as
# SYSTEM, registers a service and starts installers is often blocked. Needs osslsigncode and the
# company's code-signing certificate (PKCS#12):
#   SIGN_PFX=/secure/codesign.pfx SIGN_PASS_FILE=/secure/codesign.pass [SIGN_TSA=http://timestamp.example] make dist
# Without SIGN_PFX the agent is built unsigned, as before.
sign_exe() {
  [ -n "${SIGN_PFX:-}" ] || return 0
  command -v osslsigncode >/dev/null || { echo "SIGN_PFX is set but osslsigncode is not installed" >&2; exit 1; }
  local args=(sign -pkcs12 "$SIGN_PFX" -n "DSS Patcher agent" -h sha256 -in "$1" -out "$1.signed")
  [ -z "${SIGN_PASS_FILE:-}" ] || args+=(-readpass "$SIGN_PASS_FILE")
  [ -z "${SIGN_TSA:-}" ] || args+=(-ts "$SIGN_TSA")
  osslsigncode "${args[@]}" >/dev/null || { rm -f "$1.signed"; echo "signing $1 failed" >&2; exit 1; }
  mv "$1.signed" "$1"
  echo "signed $(basename "$1") with $(basename "$SIGN_PFX")"
}

work=$(mktemp -d)
trap 'rm -rf "$work"; rm -f cmd/pmagent/rsrc_windows_*.syso' EXIT
agents="$work/agent-dist"
mkdir -p "$agents" dist
# Publisher, product and version information, manifest and icon in pmagent.exe: without them an
# unsigned agent looks anonymous to antivirus machine-learning engines (RCA 2026-12-02).
go run ./scripts/winres -version "$AGENT_VERSION" -dir cmd/pmagent
build_win_agent amd64 "$agents/pmagent.exe"
rm -f cmd/pmagent/rsrc_windows_*.syso
sign_exe "$agents/pmagent.exe"
build linux amd64 "$agents/pmagent-linux-amd64" pmagent
build linux arm64 "$agents/pmagent-linux-arm64" pmagent
build darwin arm64 "$agents/pmagent-macos-arm64" pmagent

for arch in amd64 arm64; do
  name="offpatch-$VERSION-linux-$arch"
  root="$work/$name"
  mkdir -p "$root/bin/linux-$arch" "$root/bin/agent-dist"
  for c in pmserver pmctl pmagent; do build linux "$arch" "$root/bin/linux-$arch/$c" "$c"; done
  cp "$agents"/* "$root/bin/agent-dist/"
  cp install-ubuntu.sh README.md "$root/"
  chmod 0755 "$root/install-ubuntu.sh" "$root/bin/linux-$arch"/*
  echo "$VERSION" > "$root/VERSION"
  echo "$AGENT_VERSION" > "$root/AGENT_VERSION"
  ( cd "$root" && find bin install-ubuntu.sh VERSION AGENT_VERSION -type f | sort | xargs sha256sum > SHA256SUMS )
  tar --owner=0 --group=0 --numeric-owner -C "$work" -czf "dist/$name.tar.gz" "$name"
  echo "dist/$name.tar.gz"
done
( cd dist && sha256sum offpatch-"$VERSION"-linux-*.tar.gz > "offpatch-$VERSION.SHA256SUMS" )
echo "dist/offpatch-$VERSION.SHA256SUMS"
# Release signature for the console's one-click upgrade (Settings > Server): servers only install
# a release whose SHA256SUMS verifies with the release key pinned in internal/upgrade. The private
# key never goes into the repository. Publish the .sig with the release (gh release upload).
RELEASE_SIGN_KEY=${RELEASE_SIGN_KEY:-$HOME/.config/offpatch/release-signing.key}
rm -f "dist/offpatch-$VERSION.SHA256SUMS.sig"
if [ -f "$RELEASE_SIGN_KEY" ]; then
  go run ./scripts/release-sign -key "$RELEASE_SIGN_KEY" "dist/offpatch-$VERSION.SHA256SUMS"
elif [ "${ALLOW_UNSIGNED:-0}" = 1 ]; then
  echo "WARNING: $RELEASE_SIGN_KEY not found: this release is unsigned and servers cannot install it from the console" >&2
else
  echo "release signing key $RELEASE_SIGN_KEY not found (set RELEASE_SIGN_KEY, or ALLOW_UNSIGNED=1 for a build the console must not install)" >&2
  exit 1
fi
