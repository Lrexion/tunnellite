#!/usr/bin/env bash
set -euo pipefail
cd "$1"
sha256sum -c upstream.sha256
for file in *.sh; do bash -n "$file"; done
# Only the verified v39 template is supported. Keep stock commands 1–19.
sed -i '
  s@^GITHUB_RAW_BASE=.*@GITHUB_RAW_BASE="https://raw.githubusercontent.com/0xdabiaoge/singbox-lite/7e5efd8ecbaf30cd00e49f2bd6d3f0d19017f237"@
  /Xray 节点管理"/a\        echo "    [20] IPv4 直出设置    [21] 私人节点与自有站点"
  s/请输入选项 \[0-19\]/请输入选项 [0-21]/
  /19) _xray_features ;;/a\            20) _require_singbox \&\& _private_dns ;;\n            21) _require_singbox \&\& _private_menu ;;
  /^    if ! check_result=.*"\$tmp_file" "\$RELAY_CONFIG_FILE"/i\    _private_rules "$tmp_file" > "$tmp_file.private" \&\& mv -f "$tmp_file.private" "$tmp_file" || return 1
  s/13) _update_script ;;/13) _private_update ;;/
  s/17) _uninstall ;;/17) _private_uninstall ;;/
  /^# 解析命令行参数/i source "$SCRIPT_DIR/extension.sh" || exit 1
  /^    rm -f "\/usr\/local\/bin\/sb"$/d
' singbox.sh
grep -q '_private_rules "$tmp_file"' singbox.sh
grep -q '20) _require_singbox && _private_dns' singbox.sh
grep -q 'source "$SCRIPT_DIR/extension.sh"' singbox.sh
bash -n singbox.sh
