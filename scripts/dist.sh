#!/usr/bin/env bash
# Build self-contained Linux release tarballs for the one-command install:
#   dist/offpatch-<version>-linux-<arch>.tar.gz
# Each holds install-ubuntu.sh, prebuilt pmserver/pmctl/pmagent, the agent
# binaries the console offers to endpoints (incl. pmagent.exe), VERSION, AGENT_VERSION and
# SHA256SUMS. On the target: tar xzf …; cd offpatch-*; sudo ./install-ubuntu.sh --role <role>
# The console (web/dist) must be built first (`make ui`); it is embedded in pmserver.
set -euo pipefail
# AGENT_EXE_ONLY (below) is a path the caller gave relative to where it runs: anchor it before the cd.
case "${AGENT_EXE_ONLY:-}" in ""|/*) ;; *) AGENT_EXE_ONLY=$PWD/$AGENT_EXE_ONLY ;; esac
cd "$(dirname "$0")/.."
# The release keys and the signed agent are looked up under $HOME (set -u: a cron job or sudo -i
# without HOME would otherwise stop with "unbound variable").
export HOME=${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}
VERSION=${VERSION:-$(tr -d ' \r\n' < VERSION 2>/dev/null)}
VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}
# Agent version: AGENT_VERSION env, else the default compiled into internal/agent (var Version).
# Written to AGENT_VERSION in the tarball; install-ubuntu.sh reads it (and never downgrades a
# local agent that has self-upgraded past it).
AGENT_VERSION=${AGENT_VERSION:-$(sed -n 's/^var Version = "\(.*\)"$/\1/p' internal/agent/agent.go | head -n 1)}
[ -n "$AGENT_VERSION" ] || { echo "cannot determine AGENT_VERSION" >&2; exit 1; }
export CGO_ENABLED=0
ldflags="-s -w -X offpatch/internal/agent.Version=$AGENT_VERSION -X offpatch/internal/server.Version=$VERSION"
build() { GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "$ldflags" -o "$3" "./cmd/$4"; }

# The agent is built differently from the server and pmctl: its bytes must not
# change unless the agent itself does.
#
# Antivirus reputation is per file. An endpoint agent that is a brand-new,
# unknown file at every release never builds any standing, and any exception a
# bank added by hash (which is how Trend Micro's machine-learning detections
# are excepted at all -- there is no path exception for them) stops matching
# the moment we publish again. Yet nothing about the agent had changed between
# 0.10.31 and 0.10.32: what changed its bytes was the commit it was built
# from. Go stamps vcs.revision, vcs.time and vcs.modified into every binary,
# so every commit produced a different pmagent.exe. -buildvcs=false keeps them
# out, and the agent's ldflags carry AGENT_VERSION alone -- not the server's
# VERSION, which the agent does not even link.
#
# What is left is the source, the dependencies and the Go toolchain, and
# go.mod pins the toolchain. So the same agent version now builds the same
# bytes, and the hash changes only when the agent really is a new program.
agent_ldflags="-s -w -X offpatch/internal/agent.Version=$AGENT_VERSION"
build_agent() { GOOS=$1 GOARCH=$2 go build -trimpath -buildvcs=false -ldflags "$agent_ldflags" -o "$3" ./cmd/pmagent; }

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

# build_agent_exe OUT: pmagent.exe for Windows amd64, with its publisher, product and version
# information, manifest and icon (without them an unsigned agent looks anonymous to antivirus
# machine-learning engines, RCA 2026-12-02). The one place pmagent.exe is built: the release below
# and the signing workflow (AGENT_EXE_ONLY) both call it, so the file the workflow signs is the
# very program this script builds.
build_agent_exe() {
  go run ./scripts/winres -version "$AGENT_VERSION" -dir cmd/pmagent
  build_agent windows amd64 "$1"
  rm -f cmd/pmagent/rsrc_windows_*.syso
}

# AGENT_EXE_ONLY=FILE: build only pmagent.exe (unsigned) into FILE and stop. Used by
# .github/workflows/sign-agent.yml, which signs it with the company's EV certificate.
if [ -n "${AGENT_EXE_ONLY:-}" ]; then
  trap 'rm -f cmd/pmagent/rsrc_windows_*.syso' EXIT
  mkdir -p "$(dirname "$AGENT_EXE_ONLY")"
  build_agent_exe "$AGENT_EXE_ONLY"
  echo "$AGENT_EXE_ONLY: pmagent $AGENT_VERSION for Windows, unsigned"
  exit 0
fi

[ -f web/dist/index.html ] || { echo "web/dist missing: run 'make ui' first" >&2; exit 1; }

# The vendor-signed agent: pmagent.exe signed with the company's EV certificate by
# .github/workflows/sign-agent.yml (the key never leaves Azure Key Vault, so it cannot be signed
# here). Download the workflow's artifact once per agent version and keep it:
#   ~/.config/offpatch/signed-agent/pmagent-<agent version>.exe   (or SIGNED_AGENT_EXE=FILE)
# Every release of that agent version packs the same signed file. Signing again would give it a
# new timestamp and new bytes, and the hash exceptions banks add for the agent would stop matching.
# The file is packed only when it is exactly the pmagent.exe built below, signed by
# $AGENT_PUBLISHER, with a signature that verifies to the committed root and a verified timestamp.
# REQUIRE_SIGNED_AGENT=1 refuses to build a release with an unsigned agent.
AGENT_PUBLISHER=${AGENT_PUBLISHER:-DATASPACE SECURITY PRIVATE LIMITED}
SIGNED_AGENT_DIR=${SIGNED_AGENT_DIR:-$HOME/.config/offpatch/signed-agent}
SIGNED_AGENT_EXE=${SIGNED_AGENT_EXE:-}
if [ -z "$SIGNED_AGENT_EXE" ] && [ -f "$SIGNED_AGENT_DIR/pmagent-$AGENT_VERSION.exe" ]; then
  SIGNED_AGENT_EXE=$SIGNED_AGENT_DIR/pmagent-$AGENT_VERSION.exe
fi
if [ -n "$SIGNED_AGENT_EXE" ]; then
  [ -z "${SIGN_PFX:-}" ] || { echo "SIGN_PFX and a vendor-signed agent ($SIGNED_AGENT_EXE) are both set: use one" >&2; exit 1; }
  [ -f "$SIGNED_AGENT_EXE" ] || { echo "SIGNED_AGENT_EXE=$SIGNED_AGENT_EXE does not exist" >&2; exit 1; }
fi

work=$(mktemp -d)
trap 'rm -rf "$work"; rm -f cmd/pmagent/rsrc_windows_*.syso' EXIT
agents="$work/agent-dist"
mkdir -p "$agents" dist
build_agent_exe "$agents/pmagent.exe"
if [ -n "$SIGNED_AGENT_EXE" ]; then
  checked=$(go run ./cmd/pmserver check-agent-exe -built "$agents/pmagent.exe" -signed "$SIGNED_AGENT_EXE" \
    -roots packaging/certs/sslcom-code-signing-root.pem -publisher "$AGENT_PUBLISHER" -timestamped 2>&1) || {
    echo "the vendor-signed agent $SIGNED_AGENT_EXE is refused: $checked" >&2
    echo "Sign this agent version ($AGENT_VERSION) with .github/workflows/sign-agent.yml from this commit." >&2
    exit 1
  }
  cp -f "$SIGNED_AGENT_EXE" "$agents/pmagent.exe"
  echo "pmagent.exe: $checked"
elif [ "${REQUIRE_SIGNED_AGENT:-0}" = 1 ] && [ -z "${SIGN_PFX:-}" ]; then
  echo "REQUIRE_SIGNED_AGENT=1, but there is no signed pmagent.exe for agent $AGENT_VERSION ($SIGNED_AGENT_DIR/pmagent-$AGENT_VERSION.exe)" >&2
  exit 1
else
  sign_exe "$agents/pmagent.exe"
  [ -n "${SIGN_PFX:-}" ] || echo "WARNING: pmagent.exe is UNSIGNED (no $SIGNED_AGENT_DIR/pmagent-$AGENT_VERSION.exe): sign it with .github/workflows/sign-agent.yml" >&2
fi
build_agent linux amd64 "$agents/pmagent-linux-amd64"
build_agent linux arm64 "$agents/pmagent-linux-arm64"
build_agent darwin arm64 "$agents/pmagent-macos-arm64"

for arch in amd64 arm64; do
  name="offpatch-$VERSION-linux-$arch"
  root="$work/$name"
  mkdir -p "$root/bin/linux-$arch" "$root/bin/agent-dist"
  for c in pmserver pmctl; do build linux "$arch" "$root/bin/linux-$arch/$c" "$c"; done
  build_agent linux "$arch" "$root/bin/linux-$arch/pmagent" # same bytes as agent-dist/pmagent-linux-$arch
  cp "$agents"/* "$root/bin/agent-dist/"
  cp install-ubuntu.sh README.md scripts/get-release.sh "$root/"
  chmod 0755 "$root/install-ubuntu.sh" "$root/get-release.sh" "$root/bin/linux-$arch"/*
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
