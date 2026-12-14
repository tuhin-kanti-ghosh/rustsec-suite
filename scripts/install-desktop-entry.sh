#!/usr/bin/env bash
# Installs the binary, icon and desktop entry for the current user.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="$repo/target/release/rustsec-suite"
if [[ ! -x "$bin" ]]; then
  bin="$repo/target/debug/rustsec-suite"
fi
if [[ ! -x "$bin" ]]; then
  echo "no binary found; run: cargo build --release -p rustsec-app" >&2
  exit 1
fi

local_bin="$HOME/.local/bin"
icons="$HOME/.local/share/icons/hicolor/256x256/apps"
apps="$HOME/.local/share/applications"
mkdir -p "$local_bin" "$icons" "$apps"

install -m 0755 "$bin" "$local_bin/rustsec-suite"
install -m 0644 "$repo/crates/app/assets/icon.png" "$icons/rustsec-suite.png"
sed "s|^Exec=.*|Exec=$local_bin/rustsec-suite|; s|^TryExec=.*|TryExec=$local_bin/rustsec-suite|" \
  "$repo/packaging/rustsec-suite.desktop" > "$apps/rustsec-suite.desktop"

if command -v update-desktop-database >/dev/null; then
  update-desktop-database "$apps" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "installed $apps/rustsec-suite.desktop -> $local_bin/rustsec-suite"
