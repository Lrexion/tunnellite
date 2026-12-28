package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const cfBase = "https://api.cloudflare.com/client/v4"

var cfHTTP = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type cfZone struct{ ID, Name string }
type cfPlan struct {
	client                 *http.Client
	secret, email, contact string
	zone                   cfZone
	host                   string
	dns                    addresses
}

func (p *cfPlan) api(path string, body any) ([]cfZone, int, error) {
	method := "GET"
	var data []byte
	if body != nil {
		method = "POST"
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
	}
	req, err := http.NewRequest(method, cfBase+path, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	if p.email == "" {
		req.Header.Set("Authorization", "Bearer "+p.secret)
	} else {
		req.Header.Set("X-Auth-Email", p.email)
		req.Header.Set("X-Auth-Key", p.secret)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("连接 Cloudflare 失败，请检查 VPS 网络和凭据格式")
	}
	defer resp.Body.Close()
	var reply struct {
		Success bool
		Errors  []struct{ Code int }
		Result  json.RawMessage
		Info    struct {
			Pages int `json:"total_pages"`
		} `json:"result_info"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&reply); err != nil || !reply.Success || resp.StatusCode/100 != 2 {
		code := 0
		if len(reply.Errors) > 0 {
			code = reply.Errors[0].Code
		}
		return nil, 0, fmt.Errorf("Cloudflare 请求失败（HTTP %d，错误码 %d），请检查网络、Zone Read 和 DNS Edit 权限", resp.StatusCode, code)
	}
	var rows []cfZone
	if body == nil {
		err = json.Unmarshal(reply.Result, &rows)
	}
	return rows, reply.Info.Pages, err
}

func (p *cfPlan) zones() ([]cfZone, error) {
	var result []cfZone
	for page := 1; ; page++ {
		rows, pages, err := p.api("/zones?status=active&per_page=50&page="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		result = append(result, rows...)
		if page >= pages {
			break
		}
	}
	if len(result) == 0 {
		return nil, errors.New("没有可用域名，请先在 Cloudflare 激活域名并授权此令牌")
	}
	return result, nil
}

func (p *cfPlan) recordPath() string { return "/zones/" + url.PathEscape(p.zone.ID) + "/dns_records" }
func (p *cfPlan) selectDNS(in *input, listen string, public addresses) error {
	var selected addresses
	ip, err := netip.ParseAddr(listen)
	if err != nil {
		return err
	}
	for _, v := range []struct {
		needed bool
		kind   string
		addr   netip.Addr
		dest   *netip.Addr
	}{
		{ip.Is4() || listen == "::", "A", public.v4, &selected.v4},
		{ip.Is6(), "AAAA", public.v6, &selected.v6},
	} {
		if !v.needed {
			continue
		}
		address := v.addr
		for !address.IsValid() || !publicAddress(address.String()) || address.Is4() != (v.kind == "A") {
			raw := in.get("请补充 "+v.kind+" 记录的公网 IP（0 返回）", "")
			if in.end || raw == "0" {
				return errors.New("已取消")
			}
			address, _ = netip.ParseAddr(raw)
		}
		*v.dest = address
		fmt.Printf("将创建 %s  %s → %s\n", v.kind, p.host, address)
	}
	p.dns = selected
	return nil
}
func (p *cfPlan) publish() error {
	var records []obj
	for _, addr := range []netip.Addr{p.dns.v4, p.dns.v6} {
		if !addr.IsValid() {
			continue
		}
		kind := "A"
		if addr.Is6() {
			kind = "AAAA"
		}
		records = append(records, obj{"type": kind, "name": p.host, "content": addr.String(), "ttl": 1, "proxied": false})
	}
	switch len(records) {
	case 1:
		_, _, err := p.api(p.recordPath(), records[0])
		return err
	case 2:
		_, _, err := p.api(p.recordPath()+"/batch", obj{"posts": records})
		return err
	default:
		return errors.New("未选择 DNS 地址")
	}
}

func publicAddress(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.Is4In6() && ip.Zone() == ""
}

func detectIP(client *http.Client) string {
	// Do not attach Cloudflare API credentials to the address lookup.
	resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || resp.StatusCode != 200 {
		return ""
	}
	for _, line := range strings.Fields(string(data)) {
		if ip, ok := strings.CutPrefix(line, "ip="); ok && publicAddress(ip) {
			return ip
		}
	}
	return ""
}

func chooseZone(in *input, zones []cfZone) (cfZone, error) {
	if len(zones) == 0 {
		return cfZone{}, errors.New("没有可用域名")
	}
	if len(zones) == 1 {
		fmt.Println("已自动选择唯一域名", zones[0].Name)
		return zones[0], nil
	}
	for j, z := range zones {
		fmt.Printf("  [%d] %s\n", j+1, z.Name)
	}
	for {
		raw := in.get("选择域名（回车选第一个，0 返回）", "1")
		if in.end {
			if err := in.r.Err(); err != nil {
				return cfZone{}, fmt.Errorf("读取域名选择失败：%w", err)
			}
			return cfZone{}, errors.New("输入已结束，未选择域名")
		}
		raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "\x1b[200~"), "\x1b[201~"))
		raw = strings.Map(func(r rune) rune {
			if r >= '０' && r <= '９' {
				return r - '０' + '0'
			}
			return r
		}, raw)
		if raw == "0" {
			return cfZone{}, errors.New("已取消")
		}
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= len(zones) {
			return zones[n-1], nil
		}
		fmt.Printf("请输入 1 到 %d 之间的编号，或输入 0 返回。\n", len(zones))
	}
}

func cfWizard(in *input, client *http.Client) (*cfPlan, error) {
	p := &cfPlan{client: client}
	fmt.Println("Cloudflare 自动配置 · 需要已接入的域名。推荐仅授权指定区域的 Zone Read、DNS Edit。")
	switch in.get("1 API Token   2 登录邮箱 + Global API Key   0 返回", "1") {
	case "1":
		p.secret = in.secret("Cloudflare API Token", "")
	case "2":
		p.email = in.get("Cloudflare 登录邮箱", "")
		if !strings.Contains(p.email, "@") || strings.ContainsAny(p.email, "\r\n") {
			return nil, errors.New("邮箱无效")
		}
		p.secret = in.secret("Cloudflare Global API Key", "")
	default:
		return nil, errors.New("已取消")
	}
	if p.secret == "" || strings.ContainsAny(p.secret, " \t\r\n") {
		return nil, errors.New("请在 VPS 终端输入有效的 Cloudflare 凭据")
	}
	zones, err := p.zones()
	if err != nil {
		return nil, err
	}
	p.zone, err = chooseZone(in, zones)
	if err != nil {
		return nil, err
	}
	p.host = "tl-" + hex.EncodeToString(randBytes(5)) + "." + p.zone.Name
	if !domainPattern.MatchString(p.host) || len(p.host) > 253 {
		return nil, errors.New("无法生成子域名")
	}
	rows, _, err := p.api(p.recordPath()+"?name="+url.QueryEscape(p.host), nil)
	if err != nil {
		return nil, err
	}
	if len(rows) > 0 {
		return nil, errors.New("子域名已占用，未覆盖现有解析，请重试")
	}
	p.contact = in.get("Let's Encrypt 通知邮箱", p.email)
	if !strings.Contains(p.contact, "@") || strings.HasPrefix(p.contact, "-") || strings.ContainsAny(p.contact, "\r\n") {
		return nil, errors.New("通知邮箱无效")
	}
	fmt.Println("新节点域名", p.host)
	return p, nil
}

func randBytes(size int) []byte { b := make([]byte, size); rand.Read(b); return b }

func (p *cfPlan) writeCredentials(dir string) (string, error) {
	f, err := os.OpenFile(filepath.Join(dir, p.host+".ini"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	var config string
	if p.email == "" {
		config = "dns_cloudflare_api_token = " + p.secret + "\n"
	} else {
		config = "dns_cloudflare_email = " + p.email + "\ndns_cloudflare_api_key = " + p.secret + "\n"
	}
	_, err = f.WriteString(config)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func (p *cfPlan) issue(in *input) (string, string, error) {
	fmt.Println("将安装 Certbot，保存 0600 凭据供自动续签，签发证书并创建新解析。不会修改已有记录。")
	if in.get("同意 Let's Encrypt 条款并继续？y/N", "n") != "y" {
		return "", "", errors.New("已取消")
	}
	dir := "/etc/letsencrypt/tunnellite"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	file, err := p.writeCredentials(dir)
	if err != nil {
		return "", "", err
	}
	base := filepath.Join("/etc/letsencrypt/live", p.host)
	cert, key := filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem")
	if err = operation("issue", p.host, p.contact, file); err != nil {
		if _, statErr := os.Stat(cert); os.IsNotExist(statErr) {
			os.Remove(file)
		}
		return "", "", err
	}
	return cert, key, nil
}
