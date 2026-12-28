# TunnelLite v0.2（授权内部 TCP 服务学习版）

轻量级 Go 数字菜单，调用官方 sing-box 1.14.11。仅面向合法授权的私有网络学习环境。不是生产级 VPN，不提供公网代理、隐藏通信或规避访问控制功能。

## 一条命令安装

在自己的 Linux 学习机（x86_64 / ARM64）上执行：

```bash
f=$(mktemp) && curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/Lrexion/tunnellite/main/install.sh -o "$f" && echo "6be5ab22be04af353c83755a1b6cd7aa7bddc020db159dcbbfe13fd4379888be  $f" | sha256sum -c && bash "$f"
```

无需 root、不会修改防火墙或 systemd、不自动打开通道。安装器下载固定版本官方核心并校验 SHA-256，按 CPU 选择预编译管理器。重装保留本地状态。安装后输入 `~/.local/bin/tunnellite` 启动菜单。

## 功能

- 每条入口独立指定私网 IPv4/IPv6、本机端口、独立 TLS 通道凭据与授权目标 IP/端口。
- 出口独立指定本机源 IPv4/IPv6，或私网受信任的认证 SOCKS5 上游。SOCKS5 本身不加密，最终出口由上游决定。
- 仅适用明确授权内部 TCP 服务；配置拒绝公共目标和未匹配路由。禁止用于未授权的网络。
- 菜单新增、编辑、删除、脱敏预览、随机凭据、核心校验和前台启动；没有公网管理面板、没有伪装页面。
- 当前唯一协议适配为 Trojan + 标准 TLS。静态说明页独立且不处理凭据。
- 系统状态文件为用户私有 0600，不得公开或上传，核心凭据非网页密码哈希。客户端需信任真实 TLS 证书。

## 验证状态

- Go 单元测试通过，包括 10 种非法配置拒绝。
- 实际 CLI 创建 3 条入口、3 条出口，官方 sing-box 1.14.11 配置 check 通过，脱敏、文件权限和冲突拒绝校验通过，见 config-test.txt。
- 安装脚本在 Linux amd64 真实下载、校验、安装并启动数字菜单；重装保留状态，篡改包拒绝。ARM64 二进制已交叉编译，未在 ARM 设备测试。
- 管理器约 3.4 MB，空闲 RSS 4144 KiB，非核心+管理器合计。128 MB 学习机整机性能尚未验证。
- 云端限制 netlink socket，无法进行实际核心转发联调。数据面真实身份认证、实流、故障行为和资源占用尚待授权环境验证，**不要将本原型用于正式生产**。

## 复现与源码
源码无外部 Go 包依赖。使用 Go 1.26+ 执行 `go test ./...`。若要在自己的隔离环境复现实际数据面测试，先从 [官方发行页](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) 获取并校验核心，然后执行：
```bash
go build -o tunnellite .
python3 tests/config_cli.py /绝对路径/sing-box
python3 tests/lab.py /绝对路径/sing-box
```
测试脚本只使用本机回环地址 127.0.0.1 与 ::1；它们是开发工具，不是部署依赖。测试脚本预期结果并非全部已实测通过。
