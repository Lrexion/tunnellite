package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func dashboard(c Config, core string) {
	color, reset := "", ""
	if f, e := os.Stdout.Stat(); e == nil && f.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" {
		color, reset = "\033[1;36m", "\033[0m"
	}
	heading := func(s string) { fmt.Println(color + s + reset) }
	state := "未指定"
	if core != "" {
		state = "文件不可用"
		if _, e := trustedCore(core); e == nil {
			state = "已找到"
		}
	}
	fmt.Println()
	heading("━━ TunnelLite v0.5.1 ━━━━━━━━━━━━━━━━━━━━")
	fmt.Printf("   sing-box %s    入口 %d    出口 %d\n", state, len(c.Entries), len(c.Exits))
	if len(c.Exits) == 0 {
		fmt.Println("   首次配置选 13，或先用 3 添加出口")
	} else if len(c.Entries) == 0 {
		fmt.Println("   下一步选 2 新增入口，或选 13 批量创建")
	}
	heading("── 节点部署 ───────────────────────────")
	fmt.Println("  [13] 多协议一键安装     [14] 证书与续签")
	fmt.Println("  [15] 服务与开机自启     [16] 一键更新")
	fmt.Println("  [17] 卸载程序           [18] 分享链接与二维码")
	fmt.Println("  [19] 全部节点链接")
	fmt.Println("  [11] 新建公网节点 · TLS / Reality 自有站点")
	fmt.Println("  [12] 查看客户端参数")
	heading("── 节点管理 ───────────────────────────")
	fmt.Println("  [1]  查看线路与出口")
	fmt.Println("  [2]  添加 / 修改入口    [3]  添加 / 修改出口")
	fmt.Println("  [4]  删除入口           [5]  删除出口")
	heading("── 配置与运行 ─────────────────────────")
	fmt.Println("  [6]  脱敏预览           [7]  校验配置")
	fmt.Println("  [8]  资源状态           [9]  前台运行 (Ctrl+C 停止)")
	fmt.Println("  [10] 生成随机凭据       [0]  退出")
}

func pick(in *input, c Config, entry bool, label, old string) string {
	var ids []string
	if entry {
		for j, v := range c.Entries {
			kind := v.kind()
			fmt.Printf("  #%d  %s · %s · %d → %s\n", j+1, v.ID, kind, v.Port, v.Exit)
			ids = append(ids, v.ID)
		}
	} else {
		for j, v := range c.Exits {
			fmt.Printf("  #%d  %s · %s · %s\n", j+1, v.ID, v.Kind, mode(v.Network))
			ids = append(ids, v.ID)
		}
	}
	id := in.get(label+"（ID 或 #序号，/ 返回）", old)
	if strings.HasPrefix(id, "#") {
		n, e := strconv.Atoi(id[1:])
		if e != nil || n < 1 || n > len(ids) {
			fmt.Println("序号无效")
			return "/"
		}
		return ids[n-1]
	}
	return id
}

func showClient(in *input, c Config) {
	id := pick(in, c, true, "选择入口", "")
	for _, v := range c.Entries {
		if v.ID != id {
			continue
		}
		if in.get("参数包含凭据，输入 SHOW 显示", "") != "SHOW" {
			return
		}
		host := v.Listen
		if host == "0.0.0.0" || host == "::" {
			host = "请填写 VPS 公网 IP 或域名"
		}
		if v.Reality == nil {
			fmt.Printf("%s · %s:%d  凭据 %s\n", v.kind(), host, v.Port, v.Password)
			if v.Domain != "" {
				fmt.Println(v.link(v.Domain))
			}
			return
		}
		pub, _ := v.Reality.public()
		fmt.Printf("VLESS / Reality · xtls-rprx-vision\n地址 %s  端口 %d\nSNI %s\nUUID %s\n公钥 %s\nShort ID %s\n", host, v.Port, v.Reality.Domain, v.Password, pub, v.Reality.Short)
		return
	}
	if id != "/" {
		fmt.Println("未找到该入口")
	}
}
