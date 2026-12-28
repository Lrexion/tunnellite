#!/usr/bin/env bash
# Produce a standalone installer containing our extension, never upstream sources.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pkg"
for arch in amd64 arm64; do
  (cd provision; GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -buildvcs=false -mod=readonly -trimpath -ldflags='-s -w' -o "$tmp/pkg/provision-$arch" .)
done
cp lite/{extension.sh,upstream.sha256,compose.sh} QR-LICENSE.txt "$tmp/pkg/"
mkdir -p .cache
out=.cache/install.sh
tar --sort=name --mtime=@0 --owner=0 --group=0 -C "$tmp/pkg" -czf "$tmp/addon.gz" .
sed "s/@SHA@/$(sha256sum "$tmp/addon.gz" | cut -d' ' -f1)/" lite/install.in >"$out"
base64 "$tmp/addon.gz" >>"$out"
echo 'SBL_ADDON' >>"$out"
echo 'install_lite "$@"' >>"$out"
bash -n "$out"
sha256sum "$out"
