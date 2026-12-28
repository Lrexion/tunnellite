package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func valid() Config {
	return Config{Exits: []Exit{{ID: "o4", Kind: "direct", Source: "127.0.0.1"}, {ID: "o6", Kind: "socks5", Source: "::1", Server: "::1", Port: 1080, Username: "u", Password: "secret"}}, Entries: []Entry{{ID: "a", Listen: "127.0.0.1", Port: 9443, Exit: "o4", Password: "test-password-123", Cert: "/lab/cert", Key: "/lab/key", Target: "127.0.0.1", TargetPort: 8080}, {ID: "b", Listen: "::1", Port: 9443, Exit: "o6", Password: "test-password-123", Cert: "/lab/cert", Key: "/lab/key", Target: "::1", TargetPort: 8080}}}
}
func TestCompile(t *testing.T) {
	v, e := compile(valid())
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(redact(v))
	s := string(b)
	for _, x := range []string{"in-a", "in-b", "out-o4", "out-o6", "inet4_bind_address", "inet6_bind_address", "reject"} {
		if !strings.Contains(s, x) {
			t.Fatal(x)
		}
	}
	if strings.Contains(s, "test-password-123") || strings.Contains(s, "secret") {
		t.Fatal("secret leak")
	}
}
func TestReject(t *testing.T) {
	cases := []func(*Config){func(c *Config) { c.Entries[0].Listen = "0.0.0.0" }, func(c *Config) { c.Entries[0].Listen = "8.8.8.8" }, func(c *Config) { c.Entries[1].Listen = "127.0.0.1" }, func(c *Config) { c.Exits[1].Server = "127.0.0.1" }, func(c *Config) { c.Exits[1].Server = "2001:4860:4860::8888" }, func(c *Config) { c.Entries[0].Target = "::1" }, func(c *Config) { c.Entries[0].Target = "8.8.8.8" }, func(c *Config) { c.Entries[0].Exit = "unknown" }, func(c *Config) { c.Entries[0].Password = "short" }, func(c *Config) { c.Exits[1].Password = "" }}
	for i, f := range cases {
		c := valid()
		f(&c)
		if _, e := compile(c); e == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestNetworkModes(t *testing.T) {
	c := valid()
	// Backward compatible: no new fields means TCP only.
	v, e := compile(c)
	if e != nil {
		t.Fatal(e)
	}
	rules := v["route"].(obj)["rules"].([]obj)
	if strings.Join(rules[0]["network"].([]string), ",") != "tcp" {
		t.Fatal("legacy widened")
	}
	c.Exits[0].Network = "both"
	c.Entries[0].Network = "both"
	c.Exits[1].Network = "udp"
	c.Entries[1].Network = "udp"
	v, e = compile(c)
	if e != nil {
		t.Fatal(e)
	}
	rules = v["route"].(obj)["rules"].([]obj)
	if strings.Join(rules[0]["network"].([]string), ",") != "tcp,udp" || strings.Join(rules[1]["network"].([]string), ",") != "udp" {
		t.Fatal(rules)
	}
	outs := v["outbounds"].([]obj)
	if outs[1]["network"] != "udp" {
		t.Fatal(outs)
	}
	c.Exits[1].Network = "both"
	v, e = compile(c)
	if e != nil {
		t.Fatal(e)
	}
	if _, found := v["outbounds"].([]obj)[1]["network"]; found {
		t.Fatal("both must omit single-valued SOCKS network")
	}
	c.Exits[1].Network = "tcp"
	if _, e = compile(c); e == nil {
		t.Fatal("UDP through TCP-only exit")
	}
	c.Entries[0].Network = "icmp"
	if _, e = compile(c); e == nil {
		t.Fatal("invalid entry network")
	}
}
