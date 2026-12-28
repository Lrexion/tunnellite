package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/skip2/go-qrcode"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

var protocols = []string{"trojan", "reality", "anytls", "hysteria2", "vless-ws", "naive"}

func (i Entry) kind() string {
	if i.Reality != nil {
		return "reality"
	}
	if i.Protocol == "" {
		return "trojan"
	}
	return i.Protocol
}
func (i Entry) inbound(port int) (obj, error) {
	if i.Reality != nil {
		return i.realityInbound(port)
	}
	tls := obj{"enabled": true, "certificate_path": i.Cert, "key_path": i.Key}
	b := obj{"type": i.kind(), "tag": "in-" + i.ID, "listen": i.Listen, "listen_port": i.Port, "tls": tls}
	user := obj{"name": i.ID, "password": i.Password}
	switch i.kind() {
	case "trojan", "anytls", "hysteria2":
	case "vless-ws":
		if !uuidPattern.MatchString(i.Password) {
			return nil, fmt.Errorf("需要有效的 UUID v4")
		}
		b["type"] = "vless"
		user = obj{"name": i.ID, "uuid": i.Password}
		b["transport"] = obj{"type": "ws", "path": "/ws"}
	case "naive":
		if mode(i.Network) != "tcp" {
			return nil, fmt.Errorf("NaiveProxy HTTPS 仅接受 TCP")
		}
		b["network"] = "tcp"
		user = obj{"username": i.ID, "password": i.Password}
	default:
		return nil, fmt.Errorf("未知协议 %s", i.Protocol)
	}
	b["users"] = []obj{user}
	return b, nil
}

func (i Entry) domain() string {
	if i.Reality != nil {
		return i.Reality.Domain
	}
	return i.Domain
}
func (i Entry) link(host string) string {
	q := url.Values{"sni": {host}}
	u := url.URL{Scheme: i.kind(), Host: net.JoinHostPort(host, strconv.Itoa(i.Port)), User: url.User(i.Password), Fragment: i.ID}
	switch i.kind() {
	case "reality":
		pub, _ := i.Reality.public()
		u.Scheme = "vless"
		q.Set("security", "reality")
		q.Set("flow", "xtls-rprx-vision")
		q.Set("fp", "chrome")
		q.Set("pbk", pub)
		q.Set("sid", i.Reality.Short)
		q.Set("type", "tcp")
	case "vless-ws":
		u.Scheme = "vless"
		q.Set("security", "tls")
		q.Set("type", "ws")
		q.Set("path", "/ws")
		q.Set("host", host)
	case "naive":
		u.Scheme = "naive+https"
		u.User = url.UserPassword(i.ID, i.Password)
		u.Fragment = ""
		return u.String()
	case "trojan":
		q.Set("security", "tls")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func share(in *input, c Config, qr bool) {
	id := "*"
	if qr {
		id = pick(in, c, true, "节点", "")
	}
	if in.get("包含登录凭据，输入 SHOW 确认", "") != "SHOW" {
		return
	}
	for _, i := range c.Entries {
		if id != "*" && i.ID != id {
			continue
		}
		host := i.domain()
		if host == "" {
			host = in.get(i.ID+" 证书域名", "")
		}
		if !domainPattern.MatchString(host) {
			fmt.Println("域名无效")
			return
		}
		link := i.link(host)
		fmt.Println(link)
		if qr {
			code, e := qrcode.New(link, qrcode.Medium)
			if e != nil {
				fmt.Println(e)
				return
			}
			fmt.Print("\033[30;47m", strings.ReplaceAll(code.ToSmallString(true), "\n", "\033[0m\n\033[30;47m"), "\033[0m")
		}
	}
}
func choices(raw string) ([]string, error) {
	if raw == "0" {
		return nil, fmt.Errorf("已返回")
	}
	if raw == "all" {
		return protocols, nil
	}
	fields := strings.Fields(strings.NewReplacer(",", " ", "，", " ").Replace(raw))
	var result []string
	seen := map[int]bool{}
	for _, s := range fields {
		n, e := strconv.Atoi(s)
		if e != nil || n < 1 || n > len(protocols) || seen[n] {
			return nil, fmt.Errorf("编号无效或重复")
		}
		seen[n] = true
		result = append(result, protocols[n-1])
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("未选择协议")
	}
	return result, nil
}
func batch(in *input, c *Config, core string) error {
	fmt.Println("[1] Trojan  [2] Reality  [3] AnyTLS  [4] Hysteria2  [5] VLESS + WS  [6] NaiveProxy")
	kinds, err := choices(in.get("多选用空格或逗号分隔，all 全选，0 返回", ""))
	if err != nil {
		return err
	}
	prefix := in.get("节点组名称", "vps")
	var plan *cfPlan
	var cert, key, domain string
	listenDefault := "0.0.0.0"
	for j := len(c.Entries) - 1; j >= 0; j-- {
		e := c.Entries[j]
		if e.domain() == "" {
			continue
		}
		if _, err := e.siteCertificate(); err != nil {
			continue
		}
		domain = e.domain()
		cert = e.Cert
		key = e.Key
		listenDefault = e.Listen
		break
	}
	for {
		prompt := "域名（回车自动从 Cloudflare 选择，或填写已解析域名，0 返回）"
		if domain != "" {
			prompt = "域名（回车复用现有证书，cf 新建，0 返回）"
		}
		choice := strings.ToLower(in.get(prompt, domain))
		if in.end || choice == "0" {
			return fmt.Errorf("已取消")
		}
		if choice == "" || choice == "cf" {
			if os.Geteuid() != 0 {
				return fmt.Errorf("Cloudflare 自动申请需要 root，请用 root 安装并运行 tl，或输入已有证书域名")
			}
			if _, err = os.Stat("/run/systemd/system"); err != nil {
				return fmt.Errorf("Cloudflare 自动续签需要 systemd，请使用已有证书")
			}
			plan, err = cfWizard(in, cfHTTP)
			if err != nil {
				return err
			}
			domain = plan.host
			cert = ""
			listenDefault = "0.0.0.0"
			if plan.ip.Is6() {
				listenDefault = "::"
			}
			break
		}
		if !domainPattern.MatchString(choice) || len(choice) > 253 || strings.HasPrefix(choice, "-") {
			fmt.Println("请填写域名，不需要 https:// 或端口")
			continue
		}
		if choice != domain {
			cert = ""
			listenDefault = "0.0.0.0"
		}
		domain = choice
		break
	}
	listen := in.get("监听 IP", listenDefault)
	if ip := net.ParseIP(listen); ip == nil || ip.IsMulticast() || plan != nil && (ip.To4() != nil) != plan.ip.Is4() {
		return fmt.Errorf("监听地址无效或与 DNS 地址族不匹配")
	}
	first := 9443
	for _, entry := range c.Entries {
		if entry.Port >= first && entry.Port < 65536-len(kinds) {
			first = entry.Port + 1
		}
	}
	start := in.num("起始端口（按选择顺序递增）", first)
	if start < 1 || start > 65536-len(kinds) {
		return fmt.Errorf("端口范围无效")
	}
	if len(c.Entries)+len(kinds) > 64 || len(c.Exits)+len(kinds) > 64 {
		return fmt.Errorf("最多 64 个节点和出口")
	}
	var nodes []Entry
	for j, k := range kinds {
		id := prefix + "-" + k
		i := Entry{Protocol: k, Domain: domain, ID: id, Listen: listen, Port: start + j, Exit: id, Network: "both"}
		if !validID.MatchString(id) {
			return fmt.Errorf("请缩短组名，只使用字母、数字、下划线或短横线")
		}
		for _, v := range c.Entries {
			if v.ID == id || v.Port == i.Port && (v.Listen == listen || v.Listen == "0.0.0.0" || listen == "0.0.0.0" || listen == "::" || v.Listen == "::") {
				return fmt.Errorf("%s 与现有节点 %s 的编号或端口冲突", id, v.ID)
			}
		}
		for _, x := range c.Exits {
			if x.ID == id {
				return fmt.Errorf("已有同名出口 %s", id)
			}
		}
		if k == "naive" {
			i.Network = "tcp"
		}
		if k == "reality" || k == "vless-ws" {
			if err = i.initReality(domain); err != nil {
				return err
			}
			if k == "vless-ws" {
				i.Reality = nil
			}
		} else {
			var key [24]byte
			if _, err = rand.Read(key[:]); err != nil {
				return err
			}
			i.Password = base64.RawURLEncoding.EncodeToString(key[:])
		}
		transport := "TCP"
		if k == "hysteria2" {
			transport = "UDP"
		}
		fmt.Printf("  %s  %d/%s\n", id, i.Port, transport)
		nodes = append(nodes, i)
		c.Exits = append(c.Exits, Exit{ID: id, Kind: "direct", Source: "auto", Network: i.Network})
	}
	if in.end || !strings.EqualFold(in.get("继续配置证书并创建以上节点？y/N", "n"), "y") {
		return fmt.Errorf("已取消")
	}
	switch {
	case plan != nil:
		cert, key, err = plan.issue(in)
	case cert == "":
		cert, key, err = certificate(in, domain)
	default:
		fmt.Println("复用证书", domain)
	}
	if err != nil {
		return err
	}
	for _, i := range nodes {
		i.Cert = cert
		i.Key = key
		c.Entries = append(c.Entries, i)
	}
	if err = check(*c, core); err != nil {
		return err
	}
	if plan != nil {
		if err = plan.publish(); err != nil {
			return fmt.Errorf("证书已签发，添加 DNS 失败，未保存节点。请检查 %s 的解析和权限：%w", domain, err)
		}
		fmt.Println("Cloudflare 解析已创建", domain)
	}
	return nil
}
