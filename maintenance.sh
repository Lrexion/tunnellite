# Embedded by the Go manager. All input is passed as positional arguments.
set -euo pipefail
umask 077
fail(){ echo "$*" >&2; exit 1; }
root(){ [[ $EUID == 0 ]] || fail "此功能需要 root 安装及运行"; }
service=tunnellite.service
unit=/etc/systemd/system/$service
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
if systemctl is-active --quiet tunnellite.service; then
  systemctl restart tunnellite.service
fi
HOOK
    chmod 700 "$hook"
    mv -f "$hook" "$hooks/tunnellite-reload"
    exit ;;
  timer) exec systemctl --no-pager status certbot.timer ;;
  renew)
    root
    [[ $2 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || fail "无效证书名称"
    exec certbot renew --no-random-sleep-on-renew --cert-name "$2" ;;
esac
prefix=$2
dir=$3
bin="$HOME/.local/bin"
launcher="$bin/tunnellite"
managed(){ [[ -f $1 && ! -L $1 ]] && grep -q '^# TunnelLite-managed-launcher-v1$' "$1"; }
[[ "$prefix" == "$HOME/.local/share/tunnellite" && "$dir" == "$prefix"/v*-* ]] && managed "$launcher" || fail "请从默认安装路径运行 tl"
if [[ -e $unit || -L $unit ]]; then
  [[ ! -L $unit ]] && grep -q '^# TunnelLite managed$' "$unit" || fail "拒绝修改其他服务"
fi
case "$1" in
  enable)
    root
    [[ -d /run/systemd/system ]] || fail "需要 systemd"
    [[ $launcher =~ ^/[a-zA-Z0-9_./-]+$ ]] || fail "安装路径包含特殊字符"
    unit_tmp=$(mktemp /etc/systemd/system/.tunnellite.XXXXXXXX)
    cat > "$unit_tmp" <<UNIT
# TunnelLite managed
[Unit]
Description=TunnelLite personal nodes
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$launcher run
Restart=on-failure
RestartSec=5
UMask=0077
PrivateTmp=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 "$unit_tmp"
    mv -f "$unit_tmp" "$unit"
    systemctl daemon-reload
    systemctl enable "$service"
    systemctl restart "$service"
    sleep 1
    systemctl is-active "$service" ;;
  stop|restart) root; systemctl "$1" "$service" ;;
  disable) root; systemctl disable --now "$service" ;;
  status) systemctl --no-pager status "$service" ;;
  logs) journalctl -u "$service" -n 60 --no-pager ;;
  update)
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    url=https://raw.githubusercontent.com/Lrexion/tunnellite/main
    for name in INSTALLER_SHA256SUMS.txt install.sh; do
      curl --proto '=https' --proto-redir '=https' -fsSL "$url/$name" -o "$tmp/$name"
    done
    (cd "$tmp"; grep -Ex '[a-f0-9]{64}  install.sh' INSTALLER_SHA256SUMS.txt | sha256sum -c -)
    cp "$launcher" "$tmp/previous"
    if managed "$bin/tl"; then cp "$bin/tl" "$tmp/previous-tl"; fi
    bash "$tmp/install.sh" --check-only
    if [[ $EUID == 0 && -f $unit ]] && systemctl is-active --quiet "$service"; then
      if ! "$launcher" check || ! systemctl restart "$service" || ! { sleep 2; systemctl is-active --quiet "$service"; }; then
        install -m 700 "$tmp/previous" "$launcher"
        if [[ -f $tmp/previous-tl ]]; then install -m 700 "$tmp/previous-tl" "$bin/tl"; fi
        systemctl restart "$service"
        fail "启动失败，已恢复原启动器"
      fi
    fi
    "$launcher" version ;;
  uninstall)
    if [[ $EUID == 0 && -f $unit ]]; then
      systemctl disable --now "$service"
      rm -- "$unit"
      systemctl daemon-reload
    fi
    if managed "$bin/tl"; then
      shortcut=/usr/local/bin/tl
      if [[ $EUID == 0 && $bin == /root/.local/bin && -L $shortcut && $(readlink "$shortcut") == "$bin/tl" ]]; then
        rm -- "$shortcut"
      fi
      rm -- "$bin/tl"
    fi
    rm -f -- "$launcher" "$dir/tunnellite" "$dir/sing-box" "$dir/libcronet.so"
    rmdir "$dir" 2>/dev/null || true
    echo "已卸载当前版本。保留状态、证书、续签任务与核心缓存。" ;;
  *) fail "未知操作" ;;
esac
