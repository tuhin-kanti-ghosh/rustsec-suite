#!/usr/bin/env bash
# Builds the release binary and packs a Linux tarball under target/release/.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

version="$(sed -n '/^\[workspace.package\]/,/^\[/p' Cargo.toml | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)"
arch="$(uname -m)"
name="rustsec-suite-$version-$arch-linux"
stage="$repo/target/release/package/$name"

cargo build --release -p rustsec-app

rm -rf "$stage"
mkdir -p "$stage"
install -m 0755 target/release/rustsec-suite "$stage/rustsec-suite"
install -m 0644 crates/app/assets/icon.png "$stage/rustsec-suite.png"
install -m 0644 packaging/rustsec-suite.desktop "$stage/rustsec-suite.desktop"
install -m 0755 "$repo/scripts/install-desktop-entry.sh" "$stage/install.sh"
install -m 0644 README.md LICENSE SECURITY.md "$stage/"

tarball="$repo/target/release/$name.tar.gz"
tar czf "$tarball" -C "$(dirname "$stage")" "$name"
sha256sum "$tarball" > "$tarball.sha256"

echo "$tarball"
cat "$tarball.sha256"
