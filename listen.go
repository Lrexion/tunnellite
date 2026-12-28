package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type addresses struct{ v4, v6 netip.Addr }

func (a addresses) mode() string {
	switch {
	case a.v4.IsValid() && a.v6.IsValid():
		return "双栈"
	case a.v6.IsValid():
		return "IPv6"
	case a.v4.IsValid():
		return "IPv4"
	default:
		return "未检测到可用路由"
	}
}

// Connecting a UDP socket selects a source from the routing table without sending data.
func routeIP(network, target string) netip.Addr {
	conn, err := net.Dial(network, target)
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	ip := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if !ip.IsGlobalUnicast() {
		return netip.Addr{}
	}
	return ip
}
func localRoutes() addresses {
	return addresses{routeIP("udp4", "1.1.1.1:443"), routeIP("udp6", "[2606:4700:4700::1111]:443")}
}

// Query each family independently. Do not publish an HTTP proxy's address.
func traceFamily(network string) netip.Addr {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _ string, host string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, host)
	}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: cfHTTP.CheckRedirect}
	addr, err := netip.ParseAddr(detectIP(client))
	if err != nil || addr.Is4() != (network == "tcp4") {
		return netip.Addr{}
	}
	return addr
}

func publicRoutes(probe func(string) netip.Addr) addresses {
	ch := make(chan netip.Addr, 1)
	go func() { ch <- probe("tcp4") }()
	v6 := probe("tcp6")
	return addresses{<-ch, v6}
}

func (a addresses) listen(mode string) (string, error) {
	switch mode {
	case "IPv4":
		return "0.0.0.0", nil
	case "IPv6":
		// sing-box opens :: as dual stack, so use the actual IPv6 interface address.
		if a.v6.Is6() {
			return a.v6.String(), nil
		}
	case "双栈":
		if a.v4.Is4() && a.v6.Is6() {
			return "::", nil
		}
	}
	return "", fmt.Errorf("本机没有所需的网络路由，请检查 VPS 网络或改选其他模式")
}

func portPrompt(in *input, first, count int, current string, plan *cfPlan) (string, int, error) {
	local := localRoutes()
	var public addresses
	if plan != nil {
		fmt.Println("正在分别检测公网 IPv4 和 IPv6…")
		public = publicRoutes(traceFamily)
	}
	return chooseListener(in, first, count, current, local, public, plan)
}

func chooseListener(in *input, first, count int, current string, local, public addresses, plan *cfPlan) (string, int, error) {
	mode := local.mode()
	if plan != nil {
		if public.v4.Is4() {
			fmt.Println("检测到公网 IPv4", public.v4)
		}
		if public.v6.Is6() {
			fmt.Println("检测到公网 IPv6", public.v6)
		}
		if public.v4.IsValid() || public.v6.IsValid() {
			mode = public.mode()
		}
	}
	for {
		listen := current
		if listen != "" {
			fmt.Println("保留现有监听", listen)
		} else {
			var err error
			listen, err = local.listen(mode)
			if err != nil {
				fmt.Println(err)
			} else {
				fmt.Println("监听模式", mode, "·", listen)
			}
		}
		raw := in.get("起始端口（直接填数字，m 手动选择网络，0 返回）", strconv.Itoa(first))
		if in.end || raw == "0" {
			return "", 0, fmt.Errorf("已取消")
		}
		if strings.EqualFold(raw, "m") || listen == "" {
			choices := "1 仅 IPv4   2 仅 IPv6   3 双栈   4 指定本机 IP"
			if plan != nil {
				choices += "   5 手动填写 DNS 地址"
			}
			opt := in.get(choices+"   0 返回", "")
			if in.end || opt == "0" {
				return "", 0, fmt.Errorf("已取消")
			}
			switch opt {
			case "1", "2", "3":
				next := map[string]string{"1": "IPv4", "2": "IPv6", "3": "双栈"}[opt]
				if _, err := local.listen(next); err != nil {
					fmt.Println(err)
					continue
				}
				current = ""
				mode = next
			case "5":
				if plan == nil {
					fmt.Println("无效选项")
					continue
				}
				public = addresses{}
				fmt.Println("输入端口后将询问所选网络的公网 IP")
			case "4":
				ip, err := netip.ParseAddr(in.get("指定本机 IP", ""))
				if err != nil || ip.Is4In6() || ip.Zone() != "" || ip.IsMulticast() || plan != nil && ip.IsLoopback() {
					fmt.Println("监听地址无效")
					continue
				}
				current = ip.String()
			default:
				fmt.Println("无效选项")
			}
			continue
		}
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65536-count {
			fmt.Printf("端口请填 1–%d\n", 65536-count)
			continue
		}
		if plan != nil {
			if err := plan.selectDNS(in, listen, public); err != nil {
				return "", 0, err
			}
		}
		return listen, port, nil
	}
}
