# Loaded by the pinned upstream manager. Never run a second sing-box daemon.
_private_state="$SINGBOX_DIR/tlp.json"
_private_tool() { "$SCRIPT_DIR/provision" "$1" "${2:-$_private_state}" "$SINGBOX_BIN"; }

_private_update() (
    local path digest tmp base=https://raw.githubusercontent.com/Lrexion/tunnellite/main
    read -r -p "输入 y 从 Lrexion/tunnellite 更新，或输入本地安装包绝对路径（回车返回）: " path || return
    if [[ $path == y ]]; then
        tmp=$(mktemp -d) || return 1
        trap 'rm -rf -- "$tmp"' EXIT
        cd "$tmp" || return 1
        curl -fsSL --proto '=https' --proto-redir '=https' "$base/INSTALLER_SHA256SUMS.txt" -o sums || return 1
        curl -fsSL --proto '=https' --proto-redir '=https' "$base/install.sh" -o install.sh || return 1
        grep -Ex '[a-f0-9]{64}  install[.]sh' sums | sha256sum -c - || return 1
        bash install.sh && _success "请退出菜单并重新输入 sbl。"
        return
    fi
    [[ -n $path ]] || return 0
    [[ $path == /* && -f $path ]] || { _error "安装包路径无效"; return 1; }
    read -r -p "请输入来自可信发布页的 SHA256 校验值: " digest || return
    [[ $digest =~ ^[0-9a-fA-F]{64}$ ]] || return 1
    tmp=$(mktemp) || return 1
    trap 'rm -f "$tmp"' EXIT
    cp -- "$path" "$tmp" && echo "$digest  $tmp" | sha256sum -c - || return 1
    bash "$tmp" && _success "请退出菜单并重新输入 sbl。"
)

_private_uninstall() {
    if [[ -e $_private_state ]]; then
        _error "请先用 [21] 删除定制节点，并备份证书和配置。"
        return 1
    fi
    local dir=/usr/local/lib/tunnellite-sbl unit=/etc/systemd/system/sblite-site.service answer
    [[ $SCRIPT_DIR == "$dir" && -f $dir/.sbl-managed && $(readlink /usr/local/bin/sbl) == "$dir/singbox.sh" ]] || return 1
    read -r -p "仅移除 sbl 菜单和自有站点服务，保留核心、配置和证书？[y/N] " answer
    [[ $answer == y ]] || return 0
    if [[ -f $unit ]] && grep -qx '# TunnelLite private site' "$unit"; then
        systemctl disable --now sblite-site.service || return 1
        rm -f "$unit" && systemctl daemon-reload || return 1
    fi
    rm -f /usr/local/bin/sbl "$dir"/{singbox.sh,parser.sh,advanced_relay.sh,xray_manager.sh,extension.sh,provision,QR-LICENSE.txt,.sbl-managed} || return 1
    rmdir "$dir" || _warn "目录中仍有其他文件，已保留"
    exit 0
}

_private_dns() {
    echo "当前策略 $(jq -r '.dns.strategy' "$CONFIG_FILE")"
    echo "[1] 仅 IPv4  [2] IPv4 优先  [3] 完整 DNS 设置  [0] 返回"
    local mode choice
    read -r -p '请选择: ' choice || return
    case $choice in
        1) mode=ipv4_only ;;
        2) mode=prefer_ipv4 ;;
        3) _dns_config_menu; return ;;
        *) return ;;
    esac
    _with_state_lock _private_change dns "$mode"
}

_private_site() {
    if [[ -s $_private_state ]] && jq -e 'any(.entries[]?; .reality != null)' "$_private_state" >/dev/null; then
        systemctl enable sblite-site.service && systemctl restart sblite-site.service &&
            sleep 1 && systemctl is-active --quiet sblite-site.service
    elif [[ -e /etc/systemd/system/sblite-site.service ]]; then
        systemctl disable --now sblite-site.service
    fi
}

_private_change() (
    set -eo pipefail
    umask 077
    local action=$1 mode=${2:-} tmp staged=0
    _ensure_relay_config || exit 1
    tmp=$(mktemp -d "$SINGBOX_DIR/.private.XXXXXXXX") || exit 1
    cleanup_private() {
        local rc=$?
        trap - EXIT INT TERM
        if (( staged )); then
            cp -p "$tmp/old" "$CONFIG_FILE"
            if [[ -f $tmp/previous ]]; then
                cp -p "$tmp/previous" "$_private_state"
            else
                rm -f "$_private_state"
            fi
            if [[ $action != dns ]]; then _private_site || _warn "站点回滚失败"; fi
            _manage_service restart || _warn "服务回滚失败"
            _error "未提交修改，已恢复原配置。"
        fi
        rm -rf -- "$tmp"
        exit "$rc"
    }
    trap cleanup_private EXIT
    trap 'exit 1' INT TERM
    cp -p "$CONFIG_FILE" "$tmp/old" || exit 1
    if [[ -f $_private_state ]]; then
        cp -p "$_private_state" "$tmp/previous" || exit 1
        cp -p "$_private_state" "$tmp/state" || exit 1
    fi
    if [[ $action == dns ]]; then
        # Keep the user's DNS server, including custom DoH, DoT and bootstrap settings.
        jq --arg m "$mode" '.dns.strategy=$m | .route.default_domain_resolver={server:.dns.final,strategy:$m}' "$CONFIG_FILE" > "$tmp/base" || exit 1
    else
        _private_tool "$action" "$tmp/state" || exit 1
        jq --slurpfile incoming "$tmp/state.inbounds" '
          .inbounds = ([.inbounds[]? | select(.tag | startswith("tlp-") | not)] + $incoming[0])
          | if (.inbounds | group_by(.listen_port) | any(length>1 and any(.[]; .tag|startswith("tlp-"))))
            then error("定制节点端口冲突") else . end
        ' "$CONFIG_FILE" > "$tmp/base" || exit 1
    fi
    _private_rules "$tmp/base" > "$tmp/new" || exit 1
    _check_combined_config_files "$SINGBOX_BIN" "$tmp/new" "$RELAY_CONFIG_FILE" || exit 1
    staged=1
    mv "$tmp/new" "$CONFIG_FILE" || exit 1
    if [[ $action != dns ]]; then
        mv "$tmp/state" "$_private_state" || exit 1
        _private_site || exit 1
    fi
    _manage_service restart || exit 1
    if [[ ${INIT_SYSTEM:-} == systemd ]]; then
        sleep 1
        systemctl is-active --quiet sing-box.service || exit 1
    fi
    staged=0
    if [[ -f $_private_state ]] && jq -e '.entries|length==0' "$_private_state" >/dev/null; then rm -f "$_private_state"; fi
    _success "已通过主配置和中转配置联合校验，服务已重启。"
)

_private_rules() {
    jq '
      [.inbounds[]? | .tag | select(startswith("tlp-"))] as $tags
      | .dns.strategy as $mode
      | .route.rules = (
          (if ($tags|length)==0 then [] else
             [{inbound:$tags,action:"resolve",server:.dns.final,strategy:$mode},
              {inbound:$tags,ip_is_private:true,action:"reject"},
              {inbound:$tags,ip_cidr:["0.0.0.0/8","100.64.0.0/10","169.254.0.0/16","224.0.0.0/3","fe80::/10","ff00::/8"],action:"reject"}]
             + (if $mode=="ipv4_only" then [{inbound:$tags,ip_cidr:["::/0"],action:"reject"}]
                elif $mode=="ipv6_only" then [{inbound:$tags,ip_cidr:["0.0.0.0/0"],action:"reject"}] else [] end)
             + [{inbound:$tags,action:"route",outbound:"direct"}] end)
          + [.route.rules[]? | select((.inbound | if type=="array" then length>0 and all(.[]; startswith("tlp-")) else false end) | not)]
        )
    ' "$1"
}

_private_menu() {
    echo "[1] 多选安装  [2] 列表  [3] 链接与二维码  [4] 全部链接  [5] 证书  [6] 删除  [0] 返回"
    local choice
    read -r -p '请选择: ' choice || return
    case $choice in
        1) _with_state_lock _private_change add ;;
        2) _private_tool list ;;
        3) _private_tool qr ;;
        4) _private_tool links ;;
        5) _private_tool cert ;;
        6) _with_state_lock _private_change remove ;;
    esac
}
