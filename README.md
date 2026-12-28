# TunnelLite v0.5.4 · 个人 VPS 节点

基于官方 sing-box 1.14.11。新建节点自动识别 IPv4、IPv6 和双栈，默认起始端口 9443，使用系统自动选择的直连出口。认证后的客户端可以指定不同的外网域名、IP 和端口。支持 TCP 和 UDP 数据报。

**升级注意** 旧版固定目标入口加载时自动切换到全网卡监听（IPv4 用 `0.0.0.0`，IPv6 用 `::`），取消原目标和端口绑定，直连出口使用 `auto`。保留认证、证书、监听端口和原有网络类型。下一次保存会去掉旧目标字段。启动前请用 `tl list` 检查端口冲突，更新弱密码并核对防火墙。公网监听会拒绝回环、私网和链路本地等目标，以保护 VPS 内部服务。

## 一条命令安装

在自己的 Linux VPS（x86_64 / ARM64）上执行：

```bash
f=$(mktemp) && curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/Lrexion/tunnellite/main/install.sh -o "$f" && echo "7029b74a635a44451a6abd2e5e6aeb493cd3d5bbb4760c3be6f3e5b5faebef2e  $f" | sha256sum -c && bash "$f"
```

无需 root、不会修改防火墙或 systemd、不自动打开通道。安装器下载固定版本官方核心并校验 SHA-256，按 CPU 选择预编译管理器。重装保留本地状态。root 默认安装时，如果找不到 `tl`，会尝试在 `/usr/local/bin/tl` 创建指向 `/root/.local/bin/tl` 的快捷链接，不覆盖已有命令。安装后输入 `tl` 进入菜单（若 PATH 尚未包括用户 bin 目录，使用 `~/.local/bin/tl` 或执行 `export PATH="$HOME/.local/bin:$PATH"`）。旧记录没有 network 字段时仍按 TCP-only 解释。

## 批量部署

想自动申请证书并开机自启，建议在使用 systemd 的 Debian / Ubuntu VPS 上以 root 安装并始终用同一账号管理。程序和状态按账号隔离。Cloudflare 自动模式只需已有激活域名，手动模式请提前将域名解析到 VPS。请勿把状态文件、分享链接、二维码或验证令牌发给别人。

1. 运行 `tl` 选 **13**，输入 `1,3,6` 或 `all`。节点组名称可直接回车。在域名提示处回车进入 Cloudflare 向导，已有可用证书时回车复用，输入 `cf` 可重新选域名。也可填写已解析的完整域名。按输入顺序分配端口，每个节点生成独立随机凭据和直连出口。
2. 确认端口后选择证书方式。程序校验证书、私钥、域名和核心配置，全部通过才保存节点。证书签发和软件包安装独立生效。
3. 按菜单显示的协议和端口放行安全组及防火墙，尽量限制客户端来源。选 **15 → 1** 启动服务并开启自启。修改配置后选 **15 → 2** 重启。前台测试用 **9**，避免与后台服务抢占端口。
4. 选 **18** 查看单个节点的链接和终端二维码，或选 **19** 输出全部链接。输入 `SHOW` 才显示凭据。客户端需支持相应协议和 URI 格式，部分客户端需要按 **12** 的参数手动填写。

| 编号 | 协议 | 按 all 顺序使用的默认监听端口 |
|---|---|---|
| 1 | Trojan + TLS | 9443/TCP |
| 2 | VLESS + Reality（Vision，自有站点） | 9444/TCP |
| 3 | AnyTLS | 9445/TCP |
| 4 | Hysteria2 | 9446/UDP |
| 5 | VLESS + WebSocket + TLS，路径 `/ws` | 9447/TCP |
| 6 | NaiveProxy HTTPS，用户名为节点 ID | 9448/TCP |

## 监听模式与端口

菜单 **2、11、13** 在起始端口处直接输入数字，例如 `23543`。多选协议依次递增。程序使用本机路由判断地址族，Cloudflare 新建域名时还会分别通过 IPv4 和 IPv6 查询公网地址。编辑已有节点或复用证书时默认沿用之前的监听地址。

如需手动切换，先在端口处输入 `m`，再选 **1** 仅 IPv4、**2** 仅 IPv6、**3** 双栈、**4** 指定本机 IP，最后填写端口。仅 IPv6 绑定路由选出的本机 IPv6 地址，双栈使用 `::`。已有域名的 DNS 不会自动改写。公网探测失败时可补填解析地址。出站探测不能确认安全组、NAT 转发和公网入站可用性。

## Cloudflare 自动向导

例如单独创建 Hysteria2，选择 **13 → 4**，在组名和域名处各按一次回车。首次配置需要 root 和 systemd。

1. 选择限定域名的 API Token（推荐，需 Zone Read 和 DNS Edit 权限），或登录邮箱加 Global API Key。凭据只在 VPS 终端输入，不要发到聊天里。
2. 只有一个已激活域名时自动选中，多个域名时按编号选择，输错可重试。向导自动生成新子域名。核对检测出的公网 IP，尤其是有 NAT 或出站代理时，必要时在端口提示处输入 `m` 选 5，手填正确的 IPv4 或 IPv6。输入证书通知邮箱。
3. 确认端口和签发后，程序使用 Certbot DNS-01 签发证书，校验节点，再按所选网络新增仅 DNS 的 A、AAAA 或双栈记录，不覆盖已有记录。自动续签所需凭据保存在 `/etc/letsencrypt/tunnellite/<节点域名>.ini`，权限 0600。删除节点或卸载不会删除 DNS、证书和续签文件。若签发成功但解析写入失败，证书会保留，可手动补齐解析并导入证书。

## 手动域名的证书与续签

- **1 HTTP-01** 使用 Certbot standalone。签发和后续续签时公网 TCP 80 必须可达且没有其他进程占用。
- **2 Cloudflare DNS-01** 在 VPS 上以 root 创建权限 0600 的 `/root/cloudflare.ini`，文件中写入 `dns_cloudflare_api_token = 你的令牌`，令牌权限限制在相应区域的 DNS 编辑和区域读取。续签需要保留文件。此方式无需开放 80 端口。
- **3 已有证书** 输入完整证书链和私钥的绝对路径。外部证书的续签和服务重启由证书提供方负责。
- 自动模式经确认后可用 apt 安装 Certbot 和所需插件，启用 `certbot.timer`。成功续签后部署钩子会重启正在运行的 TunnelLite 服务。**14** 可查看到期日期、单独申请证书、检查续签和查看定时器。前台模式需要自行重启。
- Reality 入口使用本机临时回环端口提供内嵌 `static/index.html`，随核心退出而关闭。预览中的站点端口 443 仅为占位。

## 管理

- **2 / 3** 输入 ID 或 `#序号` 修改节点和出口，可关联认证的私网 SOCKS5 上游。**4 / 5** 删除需确认，删除入口后同名出口仍保留。**11** 保留单节点向导。
- **16 一键更新** 从此仓库 main 获取安装器和 SHA-256 清单，校验通过后在默认路径安装。此操作信任 GitHub 仓库维护者。保留状态和证书，重启已运行的系统服务。
- **17 卸载** 输入 `DELETE` 停止并删除托管服务、启动器和当前版本的程序，保留状态、证书、Certbot 续签任务和缓存。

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
二维码使用 go-qrcode，许可见 QR-LICENSE.txt。使用 Go 1.26+ 执行 `go test ./...`。若要在自己的隔离环境复现实际数据面测试，先从 [官方发行页](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) 获取并校验核心，然后执行：
```bash
go build -o tunnellite .
python3 tests/config_cli.py /绝对路径/sing-box
python3 tests/lab.py /绝对路径/sing-box
# 多协议测试需将官方包中的 libcronet.so 保留在核心同目录
python3 tests/multi.py /绝对路径/sing-box
bash tests/installer.sh /绝对路径/官方核心.tar.gz
```
联调会短暂监听随机 TCP 端口（包括全网卡监听），使用临时凭据。请在隔离测试机执行。

维护安装包使用 `python3 tools/package.py`，它会重建两个架构的管理器并同步更新安装器、清单与本文校验值。
