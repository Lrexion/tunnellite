# Embedded by the Go manager. All input is passed as positional arguments.
set -euo pipefail
umask 077
fail(){ echo "$*" >&2; exit 1; }
root(){ [[ $EUID == 0 ]] || fail "此功能需要 root 安装及运行"; }
case "$1" in
  issue)
    root
    [[ -d /run/systemd/system ]] || fail "自动续签需要 systemd，或使用已有证书"
    packages=(certbot)
    args=(--standalone)
    if [[ -n $4 ]]; then
      packages+=(python3-certbot-dns-cloudflare)
      args=(--dns-cloudflare --dns-cloudflare-credentials "$4" --dns-cloudflare-propagation-seconds 60)
    fi
    if ! command -v certbot >/dev/null || { [[ -n $4 ]] && ! certbot plugins | grep 'dns-cloudflare' >/dev/null; }; then
      command -v apt-get >/dev/null || fail "请安装 Certbot 和所需 DNS 插件"
      apt-get update
      DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
    fi
    systemctl enable --now certbot.timer
    certbot certonly -n --agree-tos --email "$3" --cert-name "$2" -d "$2" --keep-until-expiring "${args[@]}"
    hooks=/etc/letsencrypt/renewal-hooks/deploy
    mkdir -p "$hooks"
    hook=$(mktemp "$hooks/.tunnellite.XXXXXXXX")
    cat > "$hook" <<'HOOK'
#!/bin/sh
if systemctl is-active --quiet sblite-site.service; then systemctl restart sblite-site.service; fi
if systemctl is-active --quiet sing-box.service; then
  systemctl restart sing-box.service
fi
HOOK
    chmod 700 "$hook"
    mv -f "$hook" "$hooks/sblite-private-reload"
    exit ;;
  timer) exec systemctl --no-pager status certbot.timer ;;
  renew)
    root
    [[ $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || fail "无效证书名称"
    exec certbot renew --no-random-sleep-on-renew --cert-name "$2" ;;
  *) fail "未知证书操作" ;;
esac
