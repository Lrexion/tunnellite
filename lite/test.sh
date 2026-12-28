#!/usr/bin/env bash
# No root, live DNS provider or host systemd required.
set -eo pipefail
bundle=$(realpath "$1")
core=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bash "$bundle" --prepare "$work/dist"
sed '/^# 解析命令行参数/,$d' "$work/dist/singbox.sh" > "$work/dist/test-main"
cat >> "$work/dist/test-main" <<'TEST'
set -eo pipefail
SINGBOX_DIR=$1
INIT_SYSTEM=test
SINGBOX_BIN=$2
CONFIG_FILE=$1/config.json
RELAY_CONFIG_FILE=$1/relay.json
_private_state=$1/tlp.json
_private_site() { :; }
_manage_service() { if [[ -e $1.fail ]]; then rm "$1.fail"; return 1; fi; return 0; }
cd "$SINGBOX_DIR"
printf "touch updated\n" > update-test
if _private_update <<< "$PWD/update-test"$'\n'"$(printf %064d 0)"; then exit 1; fi
[[ ! -e updated ]]
_private_update <<< "$PWD/update-test"$'\n'"$(sha256sum update-test | cut -d' ' -f1)"
[[ -e updated ]]
(
    export UPDATE_SOURCE=$PWD
    curl() {
        case $6 in
            */install.sh) cp "$UPDATE_SOURCE/update-test" "$8" ;;
            */INSTALLER_SHA256SUMS.txt) sha256sum "$UPDATE_SOURCE/update-test" | sed 's/  .*/  install.sh/' > "$8" ;;
            *) return 1 ;;
        esac
    }
    printf 'touch "$UPDATE_SOURCE/github-updated"\n' > update-test
    _private_update <<< y
    [[ -e github-updated ]]
)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key -out cert -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
echo '{"inbounds":[],"outbounds":[],"route":{"rules":[]}}' >relay.json
echo '{"inbounds":[{"type":"socks","tag":"native","listen":"127.0.0.1","listen_port":21233}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[],"final":"direct"}}' >config.json
_apply_dns_config local prefer_ipv4
printf 'all\nlab\nlocalhost\nm\n4\n127.0.0.1\n25330\ny\n3\n%s/cert\n%s/key\n' "$PWD" "$PWD" | _with_state_lock _private_change add
jq -e '(.inbounds|length)==7 and .inbounds[0].tag=="native"' config.json
_private_dns <<<1
jq -e '.route.default_domain_resolver.strategy=="ipv4_only" and any(.route.rules[]; .ip_cidr==["::/0"])' config.json
_apply_dns_config 'https://1.1.1.1/dns-query' prefer_ipv4
jq -e '.dns.servers[0].type=="https" and .route.rules[0].strategy=="prefer_ipv4" and all(.route.rules[];.ip_cidr!=["::/0"])' config.json
_private_dns <<<1
cp config.json previous
touch restart.fail
if _private_dns <<<2; then exit 1; fi
cmp previous config.json
[[ ! -e restart.fail ]]
python3 "$3" "$SINGBOX_BIN"
"$SCRIPT_DIR/provision" site "$_private_state" "$SINGBOX_BIN" &
site=$!
"$SINGBOX_BIN" run -c config.json -c relay.json >core.log 2>&1 &
engine=$!
trap 'kill "$engine" "$site" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$engine" || { cat core.log; exit 1; }
curl --max-time 4 -fsS --noproxy '*' --cacert cert --resolve localhost:25331:127.0.0.1 https://localhost:25331/ | grep -q '<html'
kill "$engine" "$site"
wait "$engine" || true
wait "$site" || true
trap - EXIT
printf 'lab-naive\ny\n' | _with_state_lock _private_change remove
jq -e '(.inbounds|length)==6 and all(.inbounds[]; .type!="naive")' config.json
echo "PASS: pinned upstream, six protocols, DNS menus, rollback, HTTPS site and removal"
TEST
bash "$work/dist/test-main" "$work" "$core" "$PWD/lite/test_dns.py"
