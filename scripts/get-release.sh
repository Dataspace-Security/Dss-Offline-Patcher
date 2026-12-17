#!/usr/bin/env bash
# Get a DSS Patcher release and prove it is ours before anything runs.
#
#   ./scripts/get-release.sh                 # latest release, this machine's architecture
#   ./scripts/get-release.sh 0.10.34         # a particular version
#   ./scripts/get-release.sh -C /media/usb   # verify files already carried in (no network)
#
# It checks the Ed25519 signature on SHA256SUMS against the release key pinned
# below, then every file against SHA256SUMS, then unpacks the tarball. It does
# NOT install anything: it prints the command to run, so the person installing
# decides, and can read the installer first.
#
# Why this exists: the release is signed, but verifying it by hand is four
# commands with a base64 key and an openssl invocation nobody remembers. An
# unverified download is the one step where a bank's whole supply chain can be
# swapped out, so it must not be the convenient option.
set -euo pipefail

REPO=Dataspace-Security/Dss-Offline-Patcher

# The release signing keys, as pinned in internal/upgrade (releaseKeys). The
# console's own upgrade refuses a release signed by any other key, and
# scripts/release-sign refuses to sign with one that is not here. A test
# (TestGetReleaseKeysMatchThePinnedOnes) fails if these drift apart.
RELEASE_KEYS=(
  "D5Fe69w0uzC7FP0AzGyK90oeMY+EYYaDBQsAQCBPAS4=" # ed25519:6e9c06d02cfaffa3
)

say()  { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

dir=""
version=""
while [ $# -gt 0 ]; do
  case $1 in
    -C|--dir) dir=${2:-}; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    -*) die "unknown option: $1 (try --help)" ;;
    *) version=$1; shift ;;
  esac
done

for t in openssl sha256sum base64 tar; do
  command -v "$t" >/dev/null 2>&1 || die "$t is required but not installed"
done

case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "no release is built for $(uname -m) machines" ;;
esac

if [ -n "$dir" ]; then
  # Air-gapped: the files were carried in. Work out the version from them.
  [ -d "$dir" ] || die "$dir is not a directory"
  cd -- "$dir"
  sums=$(ls -1 offpatch-*.SHA256SUMS 2>/dev/null | head -n 1) || true
  [ -n "${sums:-}" ] || die "no offpatch-<version>.SHA256SUMS in $dir: copy the whole release there"
  version=${sums#offpatch-}; version=${version%.SHA256SUMS}
  say "verifying the files in $dir (release $version, no network)"
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download a release (or use -C DIR for files you carried in)"
  if [ -z "$version" ]; then
    say "asking GitHub for the latest release"
    version=$(curl -fsS --proto '=https' --tlsv1.2 "https://api.github.com/repos/$REPO/releases/latest" \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v\{0,1\}\([^"]*\)".*/\1/p' | head -n 1)
    [ -n "$version" ] || die "could not read the latest version from GitHub"
  fi
  # Refuse anything that is not a plain version: it goes into URLs and file names.
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "not a version number: $version"
  dir="offpatch-$version"
  mkdir -p -- "$dir"
  cd -- "$dir"
  say "downloading release $version ($arch)"
  base="https://github.com/$REPO/releases/download/v$version"
  for f in "offpatch-$version-linux-$arch.tar.gz" "offpatch-$version.SHA256SUMS" "offpatch-$version.SHA256SUMS.sig"; do
    curl -fsSL --proto '=https' --tlsv1.2 -o "$f" "$base/$f" || die "could not download $f"
    note "$f"
  done
fi

sums="offpatch-$version.SHA256SUMS"
sig="$sums.sig"
tarball="offpatch-$version-linux-$arch.tar.gz"
for f in "$sums" "$sig" "$tarball"; do
  [ -f "$f" ] || die "$f is missing"
done

# 1. The signature, against every pinned key. An Ed25519 public key in SPKI
#    form is a fixed 12-byte header and then the key itself, so the PEM is
#    that header's base64 followed by the key exactly as pinned -- no second
#    copy of the key in another format to go stale.
say "checking the signature on $sums"
raw_sig=$(mktemp); pem=$(mktemp); trap 'rm -f -- "$raw_sig" "$pem"' EXIT
base64 -d < "$sig" > "$raw_sig" 2>/dev/null || die "$sig is not base64: this is not a DSS Patcher signature"
[ "$(wc -c < "$raw_sig")" = 64 ] || die "$sig is not a 64-byte Ed25519 signature"
ok=0
for k in "${RELEASE_KEYS[@]}"; do
  printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$k" > "$pem"
  if openssl pkeyutl -verify -pubin -inkey "$pem" -rawin -in "$sums" -sigfile "$raw_sig" >/dev/null 2>&1; then
    ok=1
    note "signed by the DSS Patcher release key"
    break
  fi
done
[ "$ok" = 1 ] || die "$sums is NOT signed by a DSS Patcher release key. Do not install these files; report it to support."

# 2. The files, against the signed list. Only the lines for files we have:
#    one architecture is downloaded, and SHA256SUMS lists both.
say "checking the files against $sums"
have=$(mktemp)
while read -r h f; do
  f=${f#\*}
  [ -f "$f" ] && printf '%s  %s\n' "$h" "$f" >> "$have"
done < "$sums"
[ -s "$have" ] || { rm -f -- "$have"; die "$sums lists none of the files here"; }
sha256sum -c --quiet "$have" || { rm -f -- "$have"; die "a file does not match the signed checksum: do not install it"; }
note "$(grep -c . "$have") file(s) match"
rm -f -- "$have"

say "unpacking $tarball"
tar xzf "$tarball"
root="offpatch-$version-linux-$arch"
[ -d "$root" ] || die "$tarball did not contain $root"

cat <<DONE

Release $version is verified and unpacked.

  cd $(pwd)/$root
  sudo ./install-ubuntu.sh

That installs a single production server (--role all) and needs no other
arguments. On a server that already runs DSS Patcher, the same command
upgrades it and keeps the role, keys, certificates and data.
DONE
