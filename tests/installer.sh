#!/usr/bin/env bash
# Exercise the default launcher inside a disposable home. Fetch updates from fixtures.
set -eu
cd "$(dirname "$0")/.."
testhome=$(mktemp -d)
trap 'rm -rf -- "$testhome"' EXIT
export HOME="$testhome" TL_FIXTURE="$PWD"
bash install.sh --check-only --core-archive "$1"
tl="$HOME/.local/bin/tl"
"$tl" version | grep 'v0.5.1'
mkdir "$HOME/mock"
cat > "$HOME/mock/curl" <<'MOCK'
#!/usr/bin/env bash
set -eu
while [[ $1 != https://* ]]; do shift; done
cp "$TL_FIXTURE/${1##*/}" "$3"
if [[ $1 == */install.sh && -e $HOME/tamper ]]; then echo '#' >> "$3"; fi
MOCK
chmod +x "$HOME/mock/curl"
export PATH="$HOME/mock:$PATH"
touch "$HOME/tamper"
printf '16\ny\n0\n' | "$tl" > "$HOME/output" 2>&1
grep FAILED "$HOME/output"
rm "$HOME/tamper"
printf '16\ny\n' | "$tl" > "$HOME/output"
grep 'install.sh: OK' "$HOME/output"
"$tl" version | grep v0.5.1
state="$HOME/.local/share/tunnellite/state.json"
echo '{}' > "$state"; chmod 600 "$state"
printf '17\nDELETE\n' | "$tl" > "$HOME/output"
test ! -e "$tl" && test -f "$state" || exit 1
echo 'PASS: installer, checksum refusal, update, uninstall with state retained'
