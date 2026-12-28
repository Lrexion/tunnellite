package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Exit struct {
	ID       string `json:"id"`
	Network  string `json:"network,omitempty"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	Server   string `json:"server,omitempty"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}
type Entry struct {
	SitePort   int      `json:"site_port,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	Reality    *Reality `json:"reality,omitempty"`
	ID         string   `json:"id"`
	Network    string   `json:"network,omitempty"`
	Listen     string   `json:"listen"`
	Port       int      `json:"port"`
	Exit       string   `json:"exit"`
	Password   string   `json:"password"`
	Cert       string   `json:"certificate"`
	Key        string   `json:"key"`
	Target     string   `json:"target,omitempty"`
	TargetPort int      `json:"target_port,omitempty"`
}
type Config struct {
	Entries []Entry `json:"entries"`
	Exits   []Exit  `json:"exits"`
}
type obj = map[string]any

var validID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,40}$")

func addr(s string) (netip.Addr, error) {
	a, e := netip.ParseAddr(s)
	if e != nil || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() || a.Zone() != "" {
		return a, fmt.Errorf("需要明确的 IPv4/IPv6 单播 IP: %s", s)
	}
	return a, nil
}
func internal(a netip.Addr) bool { return a.IsPrivate() || a.IsLoopback() }
func validPort(v int) bool       { return v >= 1 && v <= 65535 }

// Existing v0.2 records omit network and must remain TCP-only.
func mode(n string) string {
	if n == "" {
		return "tcp"
	}
	return n
}
func networks(n string) ([]string, error) {
	switch mode(n) {
	case "tcp":
		return []string{"tcp"}, nil
	case "udp":
		return []string{"udp"}, nil
	case "both":
		return []string{"tcp", "udp"}, nil
	default:
		return nil, errors.New("网络类型必须为 tcp、udp 或 both")
	}
}
func permits(exit, entry string) bool { return mode(exit) == "both" || mode(exit) == mode(entry) }

func compile(c Config) (obj, error) { return compileSites(c, nil) }
func compileSites(c Config, ports map[string]int) (obj, error) {
	if len(c.Entries) > 64 || len(c.Exits) > 64 {
		return nil, errors.New("原型最多64条入口和出口")
	}
	ins, outs, rules := []obj{}, []obj{}, []obj{}
	exits := map[string]Exit{}
	for _, x := range c.Exits {
		if !validID.MatchString(x.ID) || exits[x.ID].ID != "" {
			return nil, fmt.Errorf("出口 ID 无效或重复: %s", x.ID)
		}
		auto := x.Kind == "direct" && x.Source == "auto"
		a, e := addr(x.Source)
		if !auto && e != nil {
			return nil, e
		}
		if _, e := networks(x.Network); e != nil {
			return nil, e
		}
		o := obj{"tag": "out-" + x.ID}
		if !auto {
			if a.Is4() {
				o["inet4_bind_address"] = a.String()
			} else {
				o["inet6_bind_address"] = a.String()
			}
		}
		switch x.Kind {
		case "direct":
			if x.Server != "" || x.Port != 0 || x.Username != "" || x.Password != "" {
				return nil, errors.New("直连出口不能包含 SOCKS5 配置")
			}
			o["type"] = "direct"
		case "socks5":
			b, e := addr(x.Server)
			if e != nil {
				return nil, e
			}
			if !internal(b) {
				return nil, errors.New("教学版仅接受私有网络或本机 SOCKS5 上游；不得在公网裸传 SOCKS5")
			}
			if a.Is4() != b.Is4() || !validPort(x.Port) {
				return nil, errors.New("上游地址族须与本机源地址相符、且端口有效")
			}
			if x.Username == "" || x.Password == "" {
				return nil, errors.New("SOCKS5 上游需要独立账号密码")
			}
			o["type"] = "socks"
			o["server"] = b.String()
			o["server_port"] = x.Port
			o["version"] = "5"
			if mode(x.Network) != "both" {
				o["network"] = mode(x.Network)
			}
			o["username"] = x.Username
			o["password"] = x.Password
		default:
			return nil, errors.New("仅支持 direct 或 socks5")
		}
		exits[x.ID] = x
		outs = append(outs, o)
	}
	external := []string{}
	ids, ep := map[string]bool{}, map[string]bool{}
	for _, i := range c.Entries {
		if !validID.MatchString(i.ID) || ids[i.ID] {
			return nil, fmt.Errorf("入口 ID 无效或重复: %s", i.ID)
		}
		ids[i.ID] = true
		a, e := addr(i.Listen)
		if e != nil && !(a.IsUnspecified() && !a.Is4In6() && a.Zone() == "") {
			return nil, e
		}
		if !validPort(i.Port) {
			return nil, errors.New("监听端口必须为 1–65535")
		}
		if !a.IsLoopback() {
			external = append(external, "in-"+i.ID)
		}
		endpoint := net.JoinHostPort(a.String(), strconv.Itoa(i.Port))
		if ep[endpoint] {
			return nil, errors.New("重复监听端口: " + endpoint)
		}
		ep[endpoint] = true
		if len(i.Password) < 16 || len(i.Password) > 256 {
			return nil, errors.New("入口密码必须为16–256字符")
		}
		if !filepath.IsAbs(i.Cert) || !filepath.IsAbs(i.Key) {
			return nil, errors.New("TLS 证书和私钥必须填写绝对路径")
		}
		x, ok := exits[i.Exit]
		if !ok {
			return nil, errors.New("关联出口不存在: " + i.Exit)
		}
		allowed, e := networks(i.Network)
		if e != nil {
			return nil, e
		}
		if !permits(x.Network, i.Network) {
			return nil, errors.New("入口所选数据类型超过出口授权或能力")
		}
		port := ports[i.ID]
		if port == 0 {
			port = 443
		}
		inbound, err := i.inbound(port)
		if err != nil {
			return nil, err
		}
		ins = append(ins, inbound)
		tags := []string{"in-" + i.ID}
		rule := obj{"inbound": tags, "network": allowed, "action": "route", "outbound": "out-" + i.Exit}
		rules = append(rules, rule)
	}
	rules = append(rules, obj{"action": "reject"})
	cfg := obj{"log": obj{"level": "warn"}, "inbounds": ins, "outbounds": outs, "route": obj{"rules": rules}}
	if len(external) > 0 {
		// Resolve hostnames before enforcing the VPS network boundary.
		guard := []obj{
			{"inbound": external, "action": "resolve", "server": "system"},
			{"inbound": external, "ip_is_private": true, "action": "reject"},
			{"inbound": external, "ip_cidr": []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/128", "::1/128", "fe80::/10", "ff00::/8"}, "action": "reject"},
		}
		cfg["route"] = obj{"rules": append(guard, rules...)}
		cfg["dns"] = obj{"servers": []obj{{"type": "local", "tag": "system"}}}
	}
	return cfg, nil
}
func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, a := range t {
			if k == "password" || k == "uuid" || k == "private_key" || k == "short_id" {
				t[k] = "***"
			} else {
				t[k] = redact(a)
			}
		}
	case []obj:
		for _, a := range t {
			redact(a)
		}
	case []any:
		for j, a := range t {
			t[j] = redact(a)
		}
	}
	return v
}
func load(path string) (Config, error) {
	c := Config{Entries: []Entry{}, Exits: []Exit{}}
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return c, errors.New("状态文件必须是普通文件且权限为0600（或更严格）")
	}
	f, e := os.Open(path)
	if e != nil {
		return c, e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, e
	}
	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("状态文件含无效尾部")
	}
	// Old records used a mandatory target. Normalize them before any command
	// can start a node, and drop the legacy fields on the next save.
	migrated := false
	for j := range c.Entries {
		i := &c.Entries[j]
		if i.Target == "" && i.TargetPort == 0 {
			continue
		}
		migrated = true
		old, err := addr(i.Listen)
		if err != nil {
			return c, err
		}
		i.Listen = "0.0.0.0"
		if old.Is6() {
			i.Listen = "::"
		}
		i.Target = ""
		i.TargetPort = 0
		for n := range c.Exits {
			if c.Exits[n].ID == i.Exit && c.Exits[n].Kind == "direct" {
				c.Exits[n].Source = "auto"
			}
		}
	}
	if migrated {
		fmt.Fprintln(os.Stderr, "旧入口已改为全网卡监听，客户端可指定外网目标。运行前请检查 tl list 和防火墙。")
	}
	_, e = compile(c)
	return c, e
}
func atomicJSON(path string, v any) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".draft-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		enc := json.NewEncoder(f)
		enc.SetIndent("", "  ")
		e = enc.Encode(v)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func prepare(c Config, ports map[string]int) (string, error) {
	cfg, e := compileSites(c, ports)
	if e != nil {
		return "", e
	}
	if len(c.Entries) == 0 {
		return "", errors.New("至少配置一条入口")
	}
	f, e := os.CreateTemp("", "tunnellite-*")
	if e != nil {
		return "", e
	}
	name := f.Name()
	e = json.NewEncoder(f).Encode(cfg)
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(name)
		return "", e
	}
	return name, nil
}
func trustedCore(core string) (string, error) {
	if core == "" {
		return "", errors.New("未指定可信 sing-box 路径")
	}
	p, e := filepath.Abs(core)
	if e != nil {
		return "", e
	}
	i, e := os.Stat(p)
	if e != nil || !i.Mode().IsRegular() {
		return "", errors.New("核心文件不存在或不是普通文件")
	}
	return p, nil
}
func validateCore(p, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "check", "-c", path)
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("核心 check 未通过: %w；请核对 TLS 文件、核心版本、配置", e)
	}
	return nil
}
func check(c Config, core string) error {
	p, e := trustedCore(core)
	if e != nil {
		return e
	}
	for _, i := range c.Entries {
		if i.domain() != "" {
			if _, err := i.siteCertificate(); err != nil {
				return err
			}
		}
	}
	f, e := prepare(c, nil)
	if e != nil {
		return e
	}
	defer os.Remove(f)
	return validateCore(p, f)
}

// Run one upstream engine in the foreground, without installing services or changing host firewall.

type input struct {
	tty *os.File
	r   *bufio.Scanner
	end bool
}

func (i *input) get(label, old string) string {
	if old != "" {
		fmt.Printf("%s [%s]: ", label, old)
	} else {
		fmt.Printf("%s: ", label)
	}
	if !i.r.Scan() {
		i.end = true
		return old
	}
	v := strings.TrimSpace(i.r.Text())
	if v == "" {
		return old
	}
	return v
}
func (i *input) num(label string, old int) int {
	n, e := strconv.Atoi(i.get(label, strconv.Itoa(old)))
	if e != nil {
		return -1
	}
	return n
}
func (i *input) secret(label, old string) string {
	if old == "" {
		fmt.Printf("%s: ", label)
	} else {
		fmt.Printf("%s（回车保留已有值）: ", label)
	}
	hidden := false
	if i.tty != nil {
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = i.tty
		if cmd.Run() == nil {
			hidden = true
		}
		if hidden {
			defer func() { cmd := exec.Command("stty", "echo"); cmd.Stdin = i.tty; _ = cmd.Run(); fmt.Println() }()
		} else {
			fmt.Println("无法关闭终端回显，请改用受保护的本地配置文件；本次不读入密码")
			return old
		}
	}
	if !i.r.Scan() {
		i.end = true
		return old
	}
	v := strings.TrimSpace(i.r.Text())
	if v == "" {
		return old
	}
	return v
}
func list(c Config) {
	fmt.Println("入口 ID | 监听 | 数据类型 | 出口 | 目标 | 协议")
	for _, i := range c.Entries {
		kind := i.kind()
		fmt.Printf("%s | %s | %s | %s | %s | %s\n", i.ID, net.JoinHostPort(i.Listen, strconv.Itoa(i.Port)), mode(i.Network), i.Exit, "客户端指定", kind)
	}
	fmt.Println("出口 ID | 类型 | 数据类型 | 本机源地址 | SOCKS5 下一跳")
	for _, x := range c.Exits {
		fmt.Printf("%s | %s | %s | %s | %s\n", x.ID, x.Kind, mode(x.Network), x.Source, x.Server)
	}
}
