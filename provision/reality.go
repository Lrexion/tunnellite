package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"time"
)

//go:embed static/index.html
var home []byte

type Reality struct {
	Domain  string `json:"domain"`
	Private string `json:"private_key"`
	Short   string `json:"short_id"`
}

var uuidPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
var domainPattern = regexp.MustCompile("^[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)*$")

func (i *Entry) initReality(domain string) error {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var b [24]byte
	if _, err = rand.Read(b[:]); err != nil {
		return err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	i.Password = fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
	i.Reality = &Reality{domain, base64.RawURLEncoding.EncodeToString(k.Bytes()), hex.EncodeToString(b[16:])}
	return nil
}

func (r Reality) public() (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(r.Private)
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func (i Entry) realityInbound(port int) (obj, error) {
	r := i.Reality
	_, ipErr := netip.ParseAddr(r.Domain)
	_, keyErr := r.public()
	short, err := hex.DecodeString(r.Short)
	if !domainPattern.MatchString(r.Domain) || len(r.Domain) > 253 || ipErr == nil || keyErr != nil || err != nil || len(short) != 8 || !uuidPattern.MatchString(i.Password) {
		return nil, fmt.Errorf("入口 %s 的 Reality 域名或凭据无效", i.ID)
	}
	return obj{"type": "vless", "tag": "in-" + i.ID, "listen": i.Listen, "listen_port": i.Port,
		"users": []obj{{"name": i.ID, "uuid": i.Password, "flow": "xtls-rprx-vision"}},
		"tls":   obj{"enabled": true, "server_name": r.Domain, "reality": obj{"enabled": true, "handshake": obj{"server": "127.0.0.1", "server_port": port}, "private_key": r.Private, "short_id": []string{r.Short}}}}, nil
}

// Only the embedded page is served. No user-controlled document root or upstream.
func (i Entry) siteCertificate() (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(i.Cert, i.Key)
	if err != nil {
		return cert, err
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return cert, err
		}
	}
	if err = cert.Leaf.VerifyHostname(i.domain()); err != nil {
		return cert, err
	}
	now := time.Now()
	if now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter) {
		return cert, fmt.Errorf("证书不在有效期内")
	}
	return cert, nil
}

func startSite(cert tls.Certificate) (int, func(), error) { return startSiteOn(cert, "127.0.0.1:0") }
func startSiteOn(cert tls.Certificate, bind string) (int, func(), error) {
	l, err := net.Listen("tcp4", bind)
	if err != nil {
		return 0, nil, err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" || (r.Method != "GET" && r.Method != "HEAD") {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write(home)
		})}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	return l.Addr().(*net.TCPAddr).Port, func() { srv.Close(); l.Close() }, nil
}
