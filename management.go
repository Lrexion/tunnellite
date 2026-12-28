package main

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed maintenance.sh
var maintenance string

func operation(args ...string) error {
	cmd := exec.Command("bash", append([]string{"-c", maintenance, "tunnellite"}, args...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

func certificate(in *input, domain string) (string, string, error) {
	if !domainPattern.MatchString(domain) || strings.HasPrefix(domain, "-") || len(domain) > 253 {
		return "", "", fmt.Errorf("域名无效")
	}
	base := filepath.Join("/etc/letsencrypt/live", domain)
	cert, key := filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem")
	method := in.get("证书 1 自动 HTTP (80/TCP)  2 Cloudflare DNS  3 导入已有证书  0 返回", "1")
	switch method {
	case "1", "2":
		if os.Geteuid() != 0 {
			return "", "", fmt.Errorf("自动签发需要以 root 运行安装和菜单，也可以选择 3 导入")
		}
		email := in.get("Let's Encrypt 通知邮箱", "")
		if !strings.Contains(email, "@") || strings.HasPrefix(email, "-") {
			return "", "", fmt.Errorf("邮箱无效")
		}
		creds := ""
		if method == "2" {
			creds = in.get("Cloudflare 凭据文件绝对路径（0600，dns_cloudflare_api_token）", "/root/cloudflare.ini")
			st, err := os.Lstat(creds)
			if !filepath.IsAbs(creds) || err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
				return "", "", fmt.Errorf("请检查凭据文件及权限")
			}
		}
		if in.end || in.get("安装所需 Certbot 组件、同意 Let's Encrypt 条款并启用续签？y/N", "n") != "y" {
			return "", "", fmt.Errorf("已取消")
		}
		if err := operation("issue", domain, email, creds); err != nil {
			return "", "", err
		}
	case "3":
		cert = in.get("证书链绝对路径", cert)
		key = in.get("私钥绝对路径", key)
	default:
		return "", "", fmt.Errorf("已取消")
	}
	if in.end || !filepath.IsAbs(cert) || !filepath.IsAbs(key) {
		return "", "", fmt.Errorf("需要完整的证书路径")
	}
	_, err := (Entry{Domain: domain, Cert: cert, Key: key}).siteCertificate()
	return cert, key, err
}

func certMenu(in *input, c Config) {
	seen := map[string]bool{}
	for _, i := range c.Entries {
		if seen[i.Cert] {
			continue
		}
		seen[i.Cert] = true
		pair, err := tls.LoadX509KeyPair(i.Cert, i.Key)
		if err != nil {
			fmt.Println(err)
			continue
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			fmt.Println(err)
			continue
		}
		fmt.Printf("%s · %v · 到期 %s\n", i.Cert, leaf.DNSNames, leaf.NotAfter.UTC())
	}
	var err error
	switch in.get("1 申请证书  2 检查续签并更新到期证书  3 续签状态  0 返回", "0") {
	case "1":
		var cert, key string
		cert, key, err = certificate(in, in.get("证书域名", ""))
		if err == nil {
			fmt.Println("证书有效，可在 13 选择导入", cert, key)
		}
	case "2":
		err = operation("renew", in.get("Certbot 证书名称（域名）", ""))
	case "3":
		err = operation("timer")
	}
	if err != nil {
		fmt.Println(err)
	}
}

func manage(in *input, choice, path, core string, c Config) error {
	action := ""
	switch choice {
	case "15":
		actions := map[string]string{"1": "enable", "2": "restart", "3": "stop", "4": "status", "5": "logs", "6": "disable"}
		action = actions[in.get("1 启动并自启  2 重启  3 停止  4 状态  5 日志  6 停止并取消自启  0 返回", "0")]
		if action == "" {
			return nil
		}
		if action == "enable" || action == "restart" {
			if err := check(c, core); err != nil {
				return err
			}
		}
	case "16":
		if in.get("从 Lrexion/tunnellite 更新并重启运行中的服务？y/N", "n") != "y" {
			return fmt.Errorf("已取消")
		}
		action = "update"
	case "17":
		if in.get("停止服务并卸载当前程序，保留配置和证书。输入 DELETE 确认", "") != "DELETE" {
			return fmt.Errorf("已取消")
		}
		action = "uninstall"
	}
	return operation(action, filepath.Dir(path), filepath.Dir(core))
}
