#!/usr/bin/env bash
# Linux x86_64; digests from official GitHub release metadata.
set -euo pipefail
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$HOME/.local/bin"
install_release() {
  local name="$1" url="$2" sha="$3"
  curl --fail --silent --show-error --location --retry 3 "$url" -o "$tmp/release.tar.gz"
  printf '%s  %s\n' "$sha" "$tmp/release.tar.gz" | sha256sum --check
  tar -xzf "$tmp/release.tar.gz" -C "$tmp" "$name"
  install -m 0755 "$tmp/$name" "$HOME/.local/bin/$name"
}
install_release trivy 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz' 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6'
install_release grype 'https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz' 'eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe'
if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$HOME/.local/bin" >> "$GITHUB_PATH"; fi
"$HOME/.local/bin/trivy" --version
"$HOME/.local/bin/grype" version
