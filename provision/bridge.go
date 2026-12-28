// Compiled alongside the TunnelLite provisioning code. Only singbox-lite runs the core.
package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
)

func main() {
	if err := bridge(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func bridge() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("usage: provision ACTION STATE CORE")
	}
	action, path, core := os.Args[1], os.Args[2], os.Args[3]
	c, err := load(path)
	if err != nil {
		return err
	}
	in := input{r: bufio.NewScanner(os.Stdin)}
	if info, e := os.Stdin.Stat(); e == nil && info.Mode()&os.ModeCharDevice != 0 {
		in.tty = os.Stdin
	}
	switch action {
	case "list":
		list(c)
	case "qr":
		share(&in, c, true)
	case "links":
		share(&in, c, false)
	case "cert":
		certMenu(&in, c)
	case "site":
		var closes []func()
		defer func() {
			for _, closeSite := range closes {
				closeSite()
			}
		}()
		for _, i := range c.Entries {
			if i.Reality == nil {
				continue
			}
			cert, err := i.siteCertificate()
			if err != nil {
				return err
			}
			_, closeSite, err := startSiteOn(cert, net.JoinHostPort("127.0.0.1", strconv.Itoa(i.SitePort)))
			if err != nil {
				return err
			}
			closes = append(closes, closeSite)
		}
		if len(closes) == 0 {
			return nil
		}
		select {}
	case "add", "remove":
		if action == "add" {
			if err := batch(&in, &c, core); err != nil {
				return err
			}
		} else {
			id := pick(&in, c, true, "删除定制节点", "")
			found := false
			for j, i := range c.Entries {
				if i.ID != id {
					continue
				}
				if in.get("确认删除 "+id+"？y/N", "n") != "y" {
					return fmt.Errorf("已取消")
				}
				c.Entries = append(c.Entries[:j], c.Entries[j+1:]...)
				for k, x := range c.Exits {
					if x.ID == i.Exit {
						c.Exits = append(c.Exits[:k], c.Exits[k+1:]...)
						break
					}
				}
				found = true
				break
			}
			if !found {
				return fmt.Errorf("未选中节点")
			}
		}
		var held []net.Listener
		defer func() {
			for _, l := range held {
				l.Close()
			}
		}()
		var ins = []obj{}
		for j := range c.Entries {
			e := &c.Entries[j]
			if e.Reality != nil && e.SitePort == 0 {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					return err
				}
				held = append(held, l)
				e.SitePort = l.Addr().(*net.TCPAddr).Port
			}
			inbound, err := e.inbound(e.SitePort)
			if err != nil {
				return err
			}
			inbound["tag"] = "tlp-" + e.ID
			ins = append(ins, inbound)
		}
		if err := atomicJSON(path+".inbounds", ins); err != nil {
			return err
		}
		return atomicJSON(path, c)
	default:
		return fmt.Errorf("未知操作")
	}
	return nil
}
