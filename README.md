# TunnelLite v0.4 · 个人 VPS 节点

基于官方 sing-box 1.14.11。新建节点默认监听所有 IPv4 网卡的 TCP 9443 端口，使用系统自动选择的直连出口。认证后的客户端可以指定不同的外网域名、IP 和端口。支持 TCP 和 UDP 数据报。

**升级注意** 旧版固定目标入口加载时自动切换到全网卡监听（IPv4 用 `0.0.0.0`，IPv6 用 `::`），取消原目标和端口绑定，直连出口使用 `auto`。保留认证、证书、监听端口和原有网络类型。下一次保存会去掉旧目标字段。启动前请用 `tl list` 检查端口冲突，更新弱密码并核对防火墙。公网监听会拒绝回环、私网和链路本地等目标，以保护 VPS 内部服务。

## 一条命令安装

在自己的 Linux VPS（x86_64 / ARM64）上执行：

```bash
f=$(mktemp) && curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/Lrexion/tunnellite/main/install.sh -o "$f" && echo "36f53f7bc43fbd0c41f53812fab4e2b8406d003171351987e504affd7f9342e9  $f" | sha256sum -c && bash "$f"
```

无需 root、不会修改防火墙或 systemd、不自动打开通道。安装器下载固定版本官方核心并校验 SHA-256，按 CPU 选择预编译管理器。重装保留本地状态。安装后输入 `tl` 进入菜单（若 PATH 尚未包括用户 bin 目录，使用 `~/.local/bin/tl` 或执行 `export PATH="$HOME/.local/bin:$PATH"`）。旧记录没有 network 字段时仍按 TCP-only 解释。

## 功能

- 每条入口独立指定 IPv4/IPv6 监听地址、TLS/TCP 端口和认证凭据；可选数据类型 `tcp`、`udp` 或 `both`。
- 出口独立指定本机源 IPv4/IPv6，或私网受信任的认证 SOCKS5 上游；每条出口可授权 TCP、UDP 或两者。UDP 需要上游实际支持 SOCKS5 UDP ASSOCIATE。SOCKS5 本身不加密，最终出口由上游决定。入口所选网络类型不得超过出口允许的类型。
- 确保 VPS 的系统 DNS 可用，安全组和防火墙允许客户端连接所选 TCP 端口。建议按客户端来源限制入站访问。
- 菜单新增、编辑、删除、脱敏预览、随机凭据、核心校验和前台启动；没有公网管理面板。
- 支持 Trojan + 标准 TLS 和 VLESS + Reality（Vision）。UDP **数据报**由成熟核心通过 TLS/TCP 通道封装，入口并不是原生 UDP/QUIC 监听，本版本不提供原生 UDP 传输。静态说明页独立且不处理凭据。
- 系统状态文件为用户私有 0600，不得公开或上传，核心凭据非网页密码哈希。客户端需信任真实 TLS 证书。

## 私人版菜单

运行 `tl`，顶部会显示核心文件和入口、出口数量。首次使用选 **[11] 新建公网节点**，输入未占用的名称，同时建立同名直连出口和入口。回车接受方括号里的默认值，最终输入 `y` 才会一起保存。已有配置可在 [2]、[3] 输入 ID 或 `#序号` 修改，输入 `/` 返回。[4]、[5] 删除需要确认。

- 选择普通 TLS 时使用原有 Trojan 配置。已有入口仍沿用原协议。
- 选择 Reality 时提供自己的域名、证书链和私钥绝对路径。程序核对密钥、证书有效期和域名，证书的签发、信任和续期由你管理。[12] 选择入口并输入 `SHOW` 才显示客户端参数，请勿分享终端记录或状态文件。
- [7] 校验配置，[9] 输入 `RUN` 前台启动。每个 Reality 入口使用本机临时回环端口提供内嵌的 `static/index.html`，随核心退出而关闭。预览中的站点端口 443 仅为占位。客户端地址请填 VPS 的公网 IP 或域名。
- 已有 SOCKS5 出口可用 [2] 重新关联。删除入口后，同名出口仍会保留。

## 快捷指令
| 命令 | 用途 |
|---|---|
| `tl` / `tl menu` | 数字菜单 |
| `tl list` / `tl status` | 查看配置（不是实时进程状态） |
| `tl check` | 调用官方核心检查配置 |
| `tl preview` | 查看脱敏配置 |
| `tl start` / `tl run` | 前台启动节点，Ctrl+C 停止 |
| `tl version` | 版本 |
| `tl help` | 命令帮助 |

## 验证状态

Linux amd64 已验证菜单、旧入口迁移、真实核心配置、证书、认证、多个目标端口、IPv4/IPv6、UDP 和 SOCKS5。测试通过本机受控上游模拟两个外网目标。ARM64 仅交叉编译。当前云环境的系统 DNS 请求被拒绝，尚未验证真实 VPS 外网连接。在可直接解析域名的测试机上给下方 lab.py 命令追加 `--internet` 可验证通过节点访问 example.com。

## 复现与源码
源码无外部 Go 包依赖。使用 Go 1.26+ 执行 `go test ./...`。若要在自己的隔离环境复现实际数据面测试，先从 [官方发行页](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) 获取并校验核心，然后执行：
```bash
go build -o tunnellite .
python3 tests/config_cli.py /绝对路径/sing-box
python3 tests/lab.py /绝对路径/sing-box
```
联调会短暂监听随机 TCP 端口（包括全网卡监听），使用临时凭据。请在隔离测试机执行。
