#!/usr/bin/env bash
# Installs a user-level desktop entry + icon so launchers show the app icon.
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

icons="$HOME/.local/share/icons/hicolor/256x256/apps"
apps="$HOME/.local/share/applications"
mkdir -p "$icons" "$apps"
install -m 0644 "$repo/crates/app/assets/icon.png" "$icons/rustsec-suite.png"

cat > "$apps/rustsec-suite.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=RustSec Suite
Comment=Local web application security testing suite
Exec=$bin
Icon=rustsec-suite
Terminal=false
Categories=Development;Security;
StartupWMClass=RustSec Suite
EOF

if command -v update-desktop-database >/dev/null; then
  update-desktop-database "$apps" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null; then
  gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "installed $apps/rustsec-suite.desktop -> $bin"
