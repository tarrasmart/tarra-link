#!/bin/sh
# Installs tarra-link, the desktop connector of Tarrasmart AI Code, on Linux or macOS.
# It downloads the archive, SHA256SUMS and SHA256SUMS.sig from GitHub Releases, checks the signature with the release
# key below (ssh-keygen -Y verify), checks the archive's SHA-256, and only then unpacks the binary.
# With a version argument it installs exactly that release (the app shows this script's SHA-256 and its
# version); the signed SHA256SUMS names the version in every archive name, so another release's files never match it.
#   curl -fsSLO https://github.com/tarrasmart/tarra-link/releases/download/connector-v<version>/install.sh
#   sh install.sh <version>
set -eu

# The release key's allowed_signers line, the same in install.ps1 and on code.tarrasmart.com/link.
RELEASE_SIGNER='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDuo4Rl0QNGKeU6M6eW+0D+phIw5owhDIU1WnBC5gWG7'
NAMESPACE='tarra-link-release@tarrasmart.com'
REPO='tarrasmart/tarra-link'

fail() {
	printf '%s\n' "$1" >&2
	exit 1
}

[ -n "$RELEASE_SIGNER" ] || fail "This install script carries no release key. Download tarra-link from https://github.com/$REPO/releases and check its checksum as code.tarrasmart.com/link shows."
command -v curl >/dev/null 2>&1 || fail "curl is needed to download tarra-link."
command -v ssh-keygen >/dev/null 2>&1 || fail "ssh-keygen is needed to check the signature (it comes with OpenSSH)."

case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "This script installs tarra-link on Linux and macOS. On Windows use install.ps1." ;;
esac
case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "tarra-link is built for x86_64 and arm64 only." ;;
esac

if [ $# -gt 0 ]; then
	printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "The version must look like 1.2.3."
	tag="connector-v$1"
else
	tag=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
	[ -n "$tag" ] || fail "Couldn't find the latest release. Try again later."
fi
version=${tag#connector-v}
asset="tarra-link_${version}_${os}_${arch}.tar.gz"
base="https://github.com/$REPO/releases/download/$tag"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
cd "$work"
printf 'Downloading tarra-link %s for %s/%s\n' "$version" "$os" "$arch"
curl -fsSLO "$base/$asset"
curl -fsSLO "$base/SHA256SUMS"
curl -fsSLO "$base/SHA256SUMS.sig"

mismatch() {
	rm -f "$asset"
	fail "The download doesn't match its checksum. Don't run it."
}

printf 'release@tarrasmart.com %s\n' "$RELEASE_SIGNER" >allowed_signers
ssh-keygen -Y verify -f allowed_signers -I release@tarrasmart.com -n "$NAMESPACE" -s SHA256SUMS.sig <SHA256SUMS >/dev/null 2>&1 || mismatch

expected=$(awk -v a="$asset" '$2 == a || $2 == "*"a { print $1 }' SHA256SUMS)
[ -n "$expected" ] || mismatch
if command -v sha256sum >/dev/null 2>&1; then
	actual=$(sha256sum "$asset" | awk '{ print $1 }')
else
	actual=$(shasum -a 256 "$asset" | awk '{ print $1 }')
fi
[ "$expected" = "$actual" ] || mismatch

if [ "$os" = darwin ] && [ -w /usr/local/bin ]; then
	dest=/usr/local/bin
else
	dest="$HOME/.local/bin"
fi
mkdir -p "$dest"
tar -xzf "$asset" tarra-link
install -m 0755 tarra-link "$dest/tarra-link"
printf 'Installed %s/tarra-link (checksum and signature checked).\n' "$dest"
case ":$PATH:" in
	*":$dest:"*) ;;
	*) printf 'Add %s to your PATH, for example: export PATH="%s:$PATH"\n' "$dest" "$dest" ;;
esac
printf 'Next: tarra-link pair\n'
