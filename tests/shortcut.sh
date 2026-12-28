#!/usr/bin/env bash
# Model root's PATH and installation layout entirely in a disposable directory.
set -euo pipefail
cd "$(dirname "$0")/.."
sandbox=$(mktemp -d)
trap 'rm -rf -- "$sandbox"' EXIT
export HOME="$sandbox/root" PATH="$sandbox/usr/local/bin:/usr/bin:/bin"
mkdir -p "$HOME" "$sandbox/usr/local/bin"
for file in install.sh maintenance.sh; do
  sed -e "s|/root/|$HOME/|g" -e "s|/usr/local/bin|$sandbox/usr/local/bin|g" \
      -e 's/\$EUID == 0/1 == 1/g' "$file" > "$sandbox/$file"
done
prefix="$HOME/.local/share/tunnellite"
shortcut="$sandbox/usr/local/bin/tl"
bash "$sandbox/install.sh" --check-only --core-archive "$1"
test "$(command -v tl)" = "$shortcut"
tl version
bash "$sandbox/install.sh" --check-only
tl version
dir=$(find "$prefix" -maxdepth 1 -type d -name 'v*-*' -print -quit)
# Only exercise cleanup on hosts without a real TunnelLite system unit.
if [[ ! -e /etc/systemd/system/tunnellite.service ]]; then
  bash "$sandbox/maintenance.sh" uninstall "$prefix" "$dir"
  test ! -L "$shortcut"
  echo 'unrelated command' > "$shortcut"
  bash "$sandbox/install.sh" --check-only
  grep -Fx 'unrelated command' "$shortcut"
fi
