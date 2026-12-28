package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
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
	ID         string `json:"id"`
	Network    string `json:"network,omitempty"`
	Listen     string `json:"listen"`
	Port       int    `json:"port"`
	Exit       string `json:"exit"`
	Password   string `json:"password"`
	Cert       string `json:"certificate"`
	Key        string `json:"key"`
	Target     string `json:"target"`
	TargetPort int    `json:"target_port"`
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

func compile(c Config) (obj, error) {
	if len(c.Entries) > 64 || len(c.Exits) > 64 {
		return nil, errors.New("原型最多64条入口和出口")
	}
	ins, outs, rules := []obj{}, []obj{}, []obj{}
	exits := map[string]Exit{}
	for _, x := range c.Exits {
		if !validID.MatchString(x.ID) || exits[x.ID].ID != "" {
			return nil, fmt.Errorf("出口 ID 无效或重复: %s", x.ID)
		}
		a, e := addr(x.Source)
		if e != nil {
			return nil, e
		}
		if _, e := networks(x.Network); e != nil {
			return nil, e
		}
		o := obj{"tag": "out-" + x.ID}
		if a.Is4() {
			o["inet4_bind_address"] = a.String()
		} else {
			o["inet6_bind_address"] = a.String()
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
	ids, ep := map[string]bool{}, map[string]bool{}
	for _, i := range c.Entries {
		if !validID.MatchString(i.ID) || ids[i.ID] {
			return nil, fmt.Errorf("入口 ID 无效或重复: %s", i.ID)
		}
		ids[i.ID] = true
		a, e := addr(i.Listen)
		if e != nil {
			return nil, e
		}
		b, e := addr(i.Target)
		if e != nil {
			return nil, e
		}
		if !internal(a) || !internal(b) {
			return nil, errors.New("教学版仅在私有地址或本机监听并访问授权私有服务")
		}
		if i.Port < 1024 || !validPort(i.Port) || !validPort(i.TargetPort) {
			return nil, errors.New("入口使用1024–65535非特权端口，目标端口必须有效")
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
		src, _ := addr(x.Source)
		if x.Kind == "direct" && src.Is4() != b.Is4() {
			return nil, errors.New("直连源地址族须与授权目标匹配")
		}
		ins = append(ins, obj{"type": "trojan", "tag": "in-" + i.ID, "listen": a.String(), "listen_port": i.Port, "users": []obj{{"name": i.ID, "password": i.Password}}, "tls": obj{"enabled": true, "certificate_path": i.Cert, "key_path": i.Key}})
		rules = append(rules, obj{"inbound": []string{"in-" + i.ID}, "ip_cidr": []string{netip.PrefixFrom(b, b.BitLen()).String()}, "port": []int{i.TargetPort}, "network": allowed, "action": "route", "outbound": "out-" + i.Exit})
	}
	rules = append(rules, obj{"action": "reject"})
	return obj{"log": obj{"level": "warn"}, "inbounds": ins, "outbounds": outs, "route": obj{"rules": rules}}, nil
}
func redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, a := range t {
			if k == "password" {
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
func prepare(c Config) (string, error) {
	cfg, e := compile(c)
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
	f, e := prepare(c)
	if e != nil {
		return e
	}
	defer os.Remove(f)
	return validateCore(p, f)
}

// Run one upstream engine in the foreground, without installing services or changing host firewall.
func run(c Config, core string) error {
	p, e := trustedCore(core)
	if e != nil {
		return e
	}
	f, e := prepare(c)
	if e != nil {
		return e
	}
	defer os.Remove(f)
	if e = validateCore(p, f); e != nil {
		return e
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "run", "-c", f)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	fmt.Println("核心配置通过，启动授权实验通道；Ctrl+C 停止。")
	e = cmd.Run()
	if ctx.Err() != nil {
		return nil
	}
	return e
}

type input struct {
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
	fmt.Printf("%s（回车保留已有值）: ", label)
	hidden := false
	if info, e := os.Stdin.Stat(); e == nil && info.Mode()&os.ModeCharDevice != 0 {
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = os.Stdin
		if cmd.Run() == nil {
			hidden = true
		}
		if hidden {
			defer func() { cmd := exec.Command("stty", "echo"); cmd.Stdin = os.Stdin; _ = cmd.Run(); fmt.Println() }()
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
	fmt.Println("入口 ID | 监听 | 数据类型 | 出口 | 授权目标")
	for _, i := range c.Entries {
		fmt.Printf("%s | %s | %s | %s | %s\n", i.ID, net.JoinHostPort(i.Listen, strconv.Itoa(i.Port)), mode(i.Network), i.Exit, net.JoinHostPort(i.Target, strconv.Itoa(i.TargetPort)))
	}
	fmt.Println("出口 ID | 类型 | 数据类型 | 本机源地址 | SOCKS5 下一跳")
	for _, x := range c.Exits {
		fmt.Printf("%s | %s | %s | %s | %s\n", x.ID, x.Kind, mode(x.Network), x.Source, x.Server)
	}
}
func preview(c Config) error {
	v, e := compile(c)
	if e != nil {
		return e
	}
	b, e := json.MarshalIndent(redact(v), "", "  ")
	if e == nil {
		fmt.Println(string(b))
	}
	return e
}
func menu(path, core string, c Config) {
	in := input{r: bufio.NewScanner(os.Stdin)}
	clone := func() Config {
		return Config{Entries: append([]Entry{}, c.Entries...), Exits: append([]Exit{}, c.Exits...)}
	}
	save := func(d Config) bool {
		if in.end {
			return false
		}
		if _, e := compile(d); e != nil {
			fmt.Println("拒绝保存:", e)
			return false
		}
		if e := atomicJSON(path, d); e != nil {
			fmt.Println("保存失败:", e)
			return false
		}
		c = d
		fmt.Println("草稿已保存")
		return true
	}
	for !in.end {
		fmt.Println("\nTunnelLite v0.3 · 授权内部 TCP/UDP 服务学习版\n1. 查看入口/出口\n2. 新增或编辑入口\n3. 新增或编辑出口\n4. 删除入口\n5. 删除出口\n6. 配置预览（脱敏）\n7. 核心配置校验\n8. 管理器资源与状态\n9. 启动/停止实验通道（前台）\n10. 生成随机凭据\n0. 退出")
		choice := in.get("请选择", "")
		switch choice {
		case "0":
			return
		case "1":
			list(c)
		case "2":
			d := clone()
			id := in.get("入口 ID", "")
			i := Entry{ID: id, Listen: "127.0.0.1", Port: 9443, TargetPort: 8080}
			idx := -1
			for j, v := range d.Entries {
				if v.ID == id {
					i = v
					idx = j
				}
			}
			i.Listen = in.get("监听私有 IP", i.Listen)
			i.Port = in.num("监听端口 (TLS/TCP)", i.Port)
			i.Network = in.get("数据类型 tcp / udp / both", mode(i.Network))
			i.Exit = in.get("关联出口 ID", i.Exit)
			i.Password = in.secret("TLS 协议凭据（首次请填 ≥16位；生成随机凭据可用选项10）", i.Password)
			i.Cert = in.get("TLS 证书绝对路径", i.Cert)
			i.Key = in.get("TLS 私钥绝对路径", i.Key)
			i.Target = in.get("授权私有目标 IP", i.Target)
			i.TargetPort = in.num("授权目标端口", i.TargetPort)
			if idx < 0 {
				d.Entries = append(d.Entries, i)
			} else {
				d.Entries[idx] = i
			}
			save(d)
		case "3":
			d := clone()
			id := in.get("出口 ID", "")
			x := Exit{ID: id, Kind: "direct", Source: "127.0.0.1"}
			idx := -1
			for j, v := range d.Exits {
				if v.ID == id {
					x = v
					idx = j
				}
			}
			x.Kind = in.get("类型 direct / socks5", x.Kind)
			x.Source = in.get("本机源 IP", x.Source)
			x.Network = in.get("出口数据类型 tcp / udp / both（SOCKS5 UDP 需上游支持）", mode(x.Network))
			if x.Kind == "socks5" {
				x.Server = in.get("授权私有 SOCKS5 上游 IP", x.Server)
				x.Port = in.num("上游端口", x.Port)
				x.Username = in.get("上游账号", x.Username)
				x.Password = in.secret("上游密码", x.Password)
			} else {
				x.Server = ""
				x.Port = 0
				x.Username = ""
				x.Password = ""
			}
			if idx < 0 {
				d.Exits = append(d.Exits, x)
			} else {
				d.Exits[idx] = x
			}
			save(d)
		case "4", "5":
			d := clone()
			id := in.get("删除 ID", "")
			found := false
			if choice == "4" {
				for j, v := range d.Entries {
					if v.ID == id {
						d.Entries = append(d.Entries[:j], d.Entries[j+1:]...)
						found = true
						break
					}
				}
			} else {
				for j, v := range d.Exits {
					if v.ID == id {
						d.Exits = append(d.Exits[:j], d.Exits[j+1:]...)
						found = true
						break
					}
				}
			}
			if found {
				save(d)
			} else {
				fmt.Println("未找到该 ID")
			}
		case "6":
			if e := preview(c); e != nil {
				fmt.Println(e)
			}
		case "7":
			if e := check(c, core); e != nil {
				fmt.Println(e)
			} else {
				fmt.Println("真实 sing-box check 通过")
			}
		case "8":
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			fmt.Printf("入口 %d，出口 %d；管理进程堆 %.2f MiB；核心未在本菜单后台运行。\n", len(c.Entries), len(c.Exits), float64(m.HeapAlloc)/1048576)
		case "9":
			if in.get("输入 RUN 确认仅连接你授权的私网服务", "") == "RUN" {
				if e := run(c, core); e != nil {
					fmt.Println("核心退出:", e)
				}
			}
		case "10":
			var b [24]byte
			if _, e := rand.Read(b[:]); e == nil {
				fmt.Println("随机凭据（请自行安全保存，仅本次显示）:", base64.RawURLEncoding.EncodeToString(b[:]))
			}
		default:
			if !in.end {
				fmt.Println("无效选项（10可生成随机凭据）")
			}
		}
	}
}
func main() {
	flag.Usage = func() { fmt.Println("TunnelLite v0.3 · 本机/私网授权学习用途"); flag.PrintDefaults() }
	state := flag.String("state", "state.json", "权限0600的状态文件")
	core := flag.String("core", "", "可信 sing-box 1.14.11 路径")
	action := flag.String("action", "menu", "menu|list|status|preview|check|start|run|version|help")
	flag.Parse()
	if flag.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "只接受一个快捷命令")
		os.Exit(2)
	}
	if flag.NArg() == 1 {
		if *action != "menu" {
			fmt.Fprintln(os.Stderr, "快捷命令和 -action 不能同时指定")
			os.Exit(2)
		}
		*action = flag.Arg(0)
	}
	switch *action {
	case "version":
		fmt.Println("TunnelLite v0.3")
		return
	case "help":
		fmt.Println("tl / tl menu     数字菜单\ntl list / tl status   查看已保存的入口/出口（非实时进程状态）\ntl check  核心配置校验\ntl preview  脱敏配置预览\ntl start / tl run  前台启动（Ctrl+C 停止）\ntl version  版本\ntl help  帮助")
		return
	}
	path, e := filepath.Abs(*state)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	c, e := load(path)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	switch *action {
	case "menu":
		menu(path, *core, c)
	case "status", "list":
		list(c)
	case "preview":
		e = preview(c)
	case "check":
		e = check(c, *core)
		if e == nil {
			fmt.Println("真实 sing-box check 通过")
		}
	case "run", "start":
		e = run(c, *core)
	default:
		e = errors.New("未知操作")
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
