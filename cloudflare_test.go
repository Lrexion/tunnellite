package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
)

type mockCF func(*http.Request) (*http.Response, error)

func (f mockCF) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func replyCF(body string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestCFWizard(t *testing.T) {
	for _, mode := range []string{"token", "global"} {
		t.Run(mode, func(t *testing.T) {
			wrote := false
			client := &http.Client{Transport: mockCF(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "www.cloudflare.com" {
					if r.Header.Get("Authorization") != "" || r.Header.Get("X-Auth-Key") != "" {
						t.Fatal("credentials leaked")
					}
					return replyCF("ip=203.0.113.1\n")
				}
				if r.URL.Host != "api.cloudflare.com" {
					t.Fatal(r.URL)
				}
				if mode == "token" && r.Header.Get("Authorization") != "Bearer test-only" {
					t.Fatal("auth")
				}
				if mode == "global" && (r.Header.Get("X-Auth-Key") != "test-only" || r.Header.Get("X-Auth-Email") != "a@example.org") {
					t.Fatal("auth")
				}
				if r.URL.Path == "/client/v4/zones" {
					if r.URL.Query().Get("page") == "1" {
						return replyCF(`{"success":true,"result":[{"id":"one","name":"example.com"}],"result_info":{"total_pages":2}}`)
					}
					return replyCF(`{"success":true,"result":[{"id":"two","name":"example.org"}]}`)
				}
				if r.URL.Path != "/client/v4/zones/two/dns_records" {
					t.Fatal(r.URL)
				}
				if r.Method == "GET" {
					return replyCF(`{"success":true,"result":[]}`)
				}
				var record obj
				if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
					t.Fatal(err)
				}
				if record["type"] != "AAAA" || record["proxied"] != false || record["content"] != "2001:db8::1" || !strings.HasSuffix(record["name"].(string), ".example.org") {
					t.Fatal(record)
				}
				wrote = true
				return replyCF(`{"success":true,"result":{"id":"new"}}`)
			})}
			answers := "1\ntest-only\n2\na@example.org\n"
			if mode == "global" {
				answers = "2\na@example.org\ntest-only\n2\n\n"
			}
			in := input{r: bufio.NewScanner(strings.NewReader(answers))}
			p, err := cfWizard(&in, client)
			if err != nil || wrote {
				t.Fatalf("wizard %v", err)
			}
			if err := p.selectDNS(&in, "2001:db8::1", addresses{v6: netip.MustParseAddr("2001:db8::1")}); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			path, err := p.writeCredentials(dir)
			if err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("permissions")
			}
			if _, err = p.writeCredentials(dir); err == nil {
				t.Fatal("overwritten")
			}
			if err = p.publish(); err != nil || !wrote {
				t.Fatal(err)
			}
		})
	}
}
func TestCFError(t *testing.T) {
	p := cfPlan{client: &http.Client{Transport: mockCF(func(*http.Request) (*http.Response, error) {
		return replyCF(`{"success":false,"errors":[{"code":9109,"message":"sensitive"}]}`)
	})}}
	_, err := p.zones()
	if err == nil || strings.Contains(err.Error(), "sensitive") || !strings.Contains(err.Error(), "9109") {
		t.Fatal(err)
	}
}

func TestSingleZoneWizard(t *testing.T) {
	client := &http.Client{Transport: mockCF(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/client/v4/zones":
			return replyCF(`{"success":true,"result":[{"id":"one","name":"example.org"}]}`)
		case "/client/v4/zones/one/dns_records":
			return replyCF(`{"success":true,"result":[]}`)
		case "/cdn-cgi/trace":
			return replyCF("ip=203.0.113.1\n")
		default:
			t.Fatal(r.URL)
			return nil, nil
		}
	})}
	in := input{r: bufio.NewScanner(strings.NewReader("1\ntest-only\nowner@example.org\n23543\n"))}
	plan, err := cfWizard(&in, client)
	if err != nil || plan.zone.Name != "example.org" || plan.contact != "owner@example.org" {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("203.0.113.1")
	a := addresses{v4: ip}
	host, port, err := chooseListener(&in, 9443, 1, "", a, a, plan)
	if err != nil || host != "0.0.0.0" || port != 23543 || plan.dns.v4 != ip {
		t.Fatal(host, port, err)
	}

}

func TestZoneChoice(t *testing.T) {
	zones := []cfZone{{Name: "one.example"}, {Name: "two.example"}}
	for raw, want := range map[string]string{"\n": "one.example", "1\n": "one.example", "２\n": "two.example", "\x1b[200~1\x1b[201~\n": "one.example", "x\n9\n2\n": "two.example"} {
		in := input{r: bufio.NewScanner(strings.NewReader(raw))}
		z, err := chooseZone(&in, zones)
		if err != nil || z.Name != want {
			t.Errorf("input %q: got %v %v", raw, z, err)
		}
	}
	for raw, want := range map[string]string{"0\n": "已取消", "": "输入已结束"} {
		in := input{r: bufio.NewScanner(strings.NewReader(raw))}
		if _, err := chooseZone(&in, zones); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("input %q: %v", raw, err)
		}
	}
}
