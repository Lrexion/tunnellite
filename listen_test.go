package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestListenModes(t *testing.T) {
	v4, v6 := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
	four, six, both := addresses{v4: v4}, addresses{v6: v6}, addresses{v4, v6}
	for _, tc := range []struct {
		name, keys    string
		local, public addresses
		want          string
		dns           addresses
	}{
		{"IPv4", "23543", four, four, "0.0.0.0", four},
		{"IPv6", "23543", six, six, v6.String(), six},
		{"dual", "23543", both, both, "::", both},
		{"only4", "m\n1\n23543", both, both, "0.0.0.0", four},
		{"only6", "m\n2\n23543", both, both, v6.String(), six},
		{"dual override", "m\n3\n23543\n2001:db8::7", both, four, "::", both},
		{"bad port", "65535\nabc\n23543", both, six, v6.String(), six},
		{"missing v6", "m\n2\n23543", four, four, "0.0.0.0", four},
		{"custom DNS", "m\n5\n23543\n203.0.113.7", four, four, "0.0.0.0", four},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &cfPlan{}
			in := input{r: bufio.NewScanner(strings.NewReader(tc.keys + "\n"))}
			ip, port, err := chooseListener(&in, 9443, 2, "", tc.local, tc.public, p)
			if err != nil || ip != tc.want || port != 23543 || p.dns != tc.dns {
				t.Fatalf("%s %d %v %v", ip, port, p.dns, err)
			}
		})
	}
}

func TestDualDNS(t *testing.T) {
	a := publicRoutes(func(network string) netip.Addr {
		if network == "tcp4" {
			return netip.MustParseAddr("203.0.113.1")
		}
		return netip.MustParseAddr("2001:db8::1")
	})
	posted := false
	p := cfPlan{zone: cfZone{ID: "one"}, host: "node.example.org", dns: a}
	p.client = &http.Client{Transport: mockCF(func(r *http.Request) (*http.Response, error) {
		var payload struct{ Posts []obj }
		if r.Method != "POST" || r.URL.Path != "/client/v4/zones/one/dns_records/batch" || json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload.Posts) != 2 {
			t.Fatal(r.URL)
		}
		for j, typ := range []string{"A", "AAAA"} {
			row := payload.Posts[j]
			if row["type"] != typ || row["name"] != p.host || row["content"] != []string{a.v4.String(), a.v6.String()}[j] || row["proxied"] != false {
				t.Fatal(row)
			}
		}
		posted = true
		return replyCF(`{"success":true,"result":{}}`)
	})}
	if err := p.publish(); err != nil || !posted {
		t.Fatal(err)
	}
}
