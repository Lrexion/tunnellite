# TunnelLite v0.3（授权内部 TCP/UDP 服务学习版）

轻量级 Go 数字菜单，调用官方 sing-box 1.14.11。仅面向合法授权的私有网络学习环境。不是生产级 VPN，不提供公网代理、隐藏通信或规避访问控制功能。

## 一条命令安装

在自己的 Linux 学习机（x86_64 / ARM64）上执行：

```bash
f=$(mktemp) && curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/Lrexion/tunnellite/main/install.sh -o "$f" && echo "f7121fe9c5dbb683db4e8e1cad8a3421f724dacda5f0acf9682f4b91187842d1  $f" | sha256sum -c && bash "$f"
```

无需 root、不会修改防火墙或 systemd、不自动打开通道。安装器下载固定版本官方核心并校验 SHA-256，按 CPU 选择预编译管理器。重装保留本地状态。安装后输入 `tl` 进入菜单（若 PATH 尚未包括用户 bin 目录，使用 `~/.local/bin/tl` 或执行 `export PATH="$HOME/.local/bin:$PATH"`）。升级不覆盖 v0.2 状态文件：旧记录没有 network 字段时仍按 TCP-only 解释。

## 功能

- 每条入口独立指定私网 IPv4/IPv6、TLS/TCP 监听端口、独立 TLS 通道凭据与授权目标 IP/端口；可选数据类型 `tcp`、`udp` 或 `both`。
- 出口独立指定本机源 IPv4/IPv6，或私网受信任的认证 SOCKS5 上游；每条出口可授权 TCP、UDP 或两者。UDP 需要上游实际支持 SOCKS5 UDP ASSOCIATE。SOCKS5 本身不加密，最终出口由上游决定。入口所选网络类型不得超过出口允许的类型。
- 仅适用明确授权内部 TCP/UDP 服务；配置拒绝公共目标和未匹配路由。禁止用于未授权的网络。
- 菜单新增、编辑、删除、脱敏预览、随机凭据、核心校验和前台启动；没有公网管理面板、没有伪装页面。
- 当前唯一协议适配为 Trojan + 标准 TLS。UDP **数据报**由成熟核心通过 TLS/TCP 通道封装，入口并不是原生 UDP/QUIC 监听，本版本不提供原生 UDP 传输。静态说明页独立且不处理凭据。
- 系统状态文件为用户私有 0600，不得公开或上传，核心凭据非网页密码哈希。客户端需信任真实 TLS 证书。

## 快捷指令
| 命令 | 用途 |
|---|---|
| `tl` / `tl menu` | 数字菜单 |
| `tl list` / `tl status` | 查看配置（不是实时进程状态） |
| `tl check` | 调用官方核心检查配置 |
| `tl preview` | 查看脱敏配置 |
| `tl start` / `tl run` | 前台启动实验，Ctrl+C 停止 |
| `tl version` | 版本 |
| `tl help` | 命令帮助 |

## 验证状态

- 安装器 BusyBox 兼容热修：使用通用的 sha256sum -c 校验，不再依赖 GNU --status；BusyBox 1.35.0 工具环境实测成功，损坏归档仍被拒绝。
- Go 单元测试通过，包括非法配置拒绝、TCP/UDP/双类型映射、旧配置兼容和不匹配的出口拒绝。
- 实际 CLI 创建 3 条入口、3 条出口，官方 sing-box 1.14.11 含 UDP 路由的配置 check 通过，脱敏、文件权限和冲突拒绝校验通过，见 config-test.txt。
- 安装脚本在 Linux amd64 真实下载、校验、安装并启动数字菜单；v0.2→v0.3 实际升级保留状态，验证 tl 快捷命令；v0.2 损坏归档拒绝测试通过。ARM64 二进制已交叉编译，未在 ARM 设备测试。
- 管理器约 3.4 MB，空闲 RSS 4180 KiB，非核心+管理器合计。128 MB 学习机整机性能尚未验证。
- 云端限制 netlink socket，无法进行实际核心转发联调。新增 UDP 数据报实验也因同一 netlink 限制未启动核心；TCP/UDP 数据面真实身份认证、实流、故障行为和资源占用尚待授权环境验证，**不要将本原型用于正式生产**。

## 复现与源码
源码无外部 Go 包依赖。使用 Go 1.26+ 执行 `go test ./...`。若要在自己的隔离环境复现实际数据面测试，先从 [官方发行页](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) 获取并校验核心，然后执行：
```bash
go build -o tunnellite .
python3 tests/config_cli.py /绝对路径/sing-box
python3 tests/lab.py /绝对路径/sing-box
```
测试脚本只使用本机回环地址 127.0.0.1 与 ::1；它们是开发工具，不是部署依赖。测试脚本预期结果并非全部已实测通过。
