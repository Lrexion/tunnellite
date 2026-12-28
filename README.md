# singbox-lite 私人定制版

以 [小老虎 singbox-lite v39](https://github.com/0xdabiaoge/singbox-lite/tree/7e5efd8ecbaf30cd00e49f2bd6d3f0d19017f237) 为基础。安装器从上游下载四个指定版本的脚本，逐个校验 SHA256 后加入扩展。自有站点和证书功能沿用 TunnelLite 的实现。

推荐在全新的 Debian 或 Ubuntu VPS 上测试。使用 root、systemd、amd64 或 arm64，需要 Bash、curl、tar、gzip 和 coreutils。安装前备份已有的 `/usr/local/etc/sing-box` 和服务文件。新版和原版 singbox-lite 共用配置和核心。旧版 `tl` 独立运行，不自动迁移，请避免端口冲突。

以 root 执行以下命令安装并打开菜单。首次使用先选 [15] 安装核心。

```bash
f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/Lrexion/tunnellite/main/install.sh -o "$f" && bash "$f" && /usr/local/bin/sbl
```

- [15] 安装官方 sing-box 核心。安装器只安装管理菜单和自有站点服务文件。
- [14] 设置 DNS 服务器和策略。[20] → [1] 仅 IPv4，[2] 优先 IPv4 并允许回退。两者保留原 DNS 服务器。DNS 策略作用于主配置。仅 IPv4 时，[21] 创建的节点也会拒绝直接指定的 IPv6 地址。原生节点与中转仍按自身路由运行。VPS 需要具备可用的 IPv4 出口。
- [21] → [1] 多选 Trojan、Reality、AnyTLS、Hysteria2、VLESS + WS、NaiveProxy。输入 all 全选。默认检测监听网络，端口提示时输入 m 可手动选择。证书可用 HTTP、Cloudflare DNS 验证或导入。自动申请会启用 Certbot 定时续签。HTTP 验证需要公网可达且空闲的 TCP 80 端口。请自行放行节点端口，Hysteria2 使用 UDP。
- [21] 管理定制节点、证书、链接和二维码。定制节点保存在 tlp.json 并同步到 config.json，保留 tlp- 标签前缀给扩展使用。请在 [21] 修改或删除这些节点，直接修改 config.json 中的定制节点会在下次同步时被覆盖。重启失败会尝试恢复配置，已签发的证书和 DNS 记录不会撤销。
- [13] 输入 y 从本仓库 main 下载并校验安装包，也可指定本地安装包和 SHA256。[17] 仅移除定制菜单和站点服务，需先删除定制节点。核心、证书和原生配置保留。

## 开发测试

在仓库根目录用 Go 构建，输出到 .cache/install.sh。测试需要联网下载固定版本的上游脚本、Python 3、jq、openssl、flock 和支持六种协议的 sing-box，且本机启用 IPv6 回环。

```bash
bash lite/build.sh
bash lite/test.sh .cache/install.sh /path/to/sing-box
```

测试使用临时目录、本地双栈 DNS、临时证书和真实核心。系统服务控制使用模拟函数，不会申请公网证书。
