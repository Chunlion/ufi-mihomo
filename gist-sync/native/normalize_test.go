package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestNormalizationDifferential(t *testing.T) {
	type Case struct {
		Config    map[string]any    `json:"config"`
		Options   map[string]string `json:"options"`
		Connected []string          `json:"connected"`
	}
	cases := []Case{}
	for _, mode := range []string{"tproxy", "tun", "off"} {
		for _, ipv6 := range []string{"off", "on"} {
			for _, stack := range []string{"auto", "mixed", "gvisor", "system", "mips"} {
				for _, private := range []bool{false, true} {
					m := map[string]any{"secret": "remote-must-be-protected-at-commit", "external-controller": "127.0.0.1:9090", "tun": map[string]any{"enable": true, "auto-route": true}, "dns": map[string]any{"enhanced-mode": "fake-ip", "proxy-server-nameserver-policy": map[string]any{"node.example": "223.5.5.5"}}, "proxies": []any{map[string]any{"name": "node", "type": "ss", "interface-name": "bad", "routing-mark": 42}}, "proxy-groups": []any{map[string]any{"name": "Proxy", "type": "select", "proxies": []any{"node"}}}, "rules": []any{"MATCH,Proxy"}, "rule-providers": map[string]any{"cn_domain": map[string]any{"type": "http", "behavior": "domain", "url": "https://example.test/rules", "override": map[string]any{"interface-name": "bad"}}}, "x-user": map[string]any{"keep": true}}
					o := map[string]string{"traffic_mode": mode, "ipv6": ipv6, "tun_stack": stack}
					if private {
						o["private_route_enabled"] = "on"
						o["private_route_cidrs"] = "10.123.4.0/24,172.29.0.0/16"
						o["private_route_policy"] = "Proxy"
						if ipv6 == "on" {
							o["private_route_cidrs"] += ",fdff:1234::/48"
						}
					}
					cases = append(cases, Case{m, o, []string{"192.168.0.1/24", "192.168.6.1/24", "2408:1::1/64"}})
				}
			}
		}
	}
	input := jsonBytes(cases)
	cmd := exec.Command("node", "../../tests/gist-sync/normalize-reference.js")
	cmd.Stdin = bytes.NewReader(input)
	b, e := cmd.Output()
	if e != nil {
		t.Fatal(e)
	}
	var expected []struct {
		OK    bool           `json:"ok"`
		Value map[string]any `json:"value"`
	}
	if e = json.Unmarshal(b, &expected); e != nil {
		t.Fatal(e)
	}
	for i, c := range cases {
		t.Run(c.Options["traffic_mode"]+"_"+c.Options["ipv6"]+"_"+c.Options["tun_stack"]+"_private_"+c.Options["private_route_enabled"], func(t *testing.T) {
			got, e := normalizeConfig(c.Config, c.Options, c.Connected)
			if (e == nil) != expected[i].OK {
				t.Fatalf("acceptance mismatch %v", e)
			}
			if e == nil && !same(got, expected[i].Value) {
				t.Fatalf("profile differs\ngot=%s\nwant=%s", jsonBytes(got), jsonBytes(expected[i].Value))
			}
		})
	}
}

func TestNormalizationUserOverrides(t *testing.T) {
	for _, mode := range []string{"tproxy", "tun", "off"} {
		t.Run(mode, func(t *testing.T) {
			config := map[string]any{
				"mode": "global", "ipv6": true, "port": 18080, "log-level": "debug", "unified-delay": false,
				"external-ui": "WebUI/custom", "external-ui-url": "https://example.test/ui.zip",
				"dns":            map[string]any{"listen": "127.0.0.1:5353", "nameserver-policy": map[string]any{"rule-set:cn_domain": []any{"1.1.1.1"}}},
				"sniffer":        map[string]any{"sniff": map[string]any{"TLS": map[string]any{"ports": []any{8443}}}},
				"rule-providers": map[string]any{"cn_domain": map[string]any{"type": "http", "behavior": "domain"}},
			}
			before := canonical(config)
			out, err := normalizeConfig(config, map[string]string{"traffic_mode": mode, "ipv6": "off"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"mode", "ipv6", "port", "log-level", "unified-delay", "external-ui", "external-ui-url"} {
				if !same(out[key], config[key]) {
					t.Errorf("user field %s was changed: %v", key, out[key])
				}
			}
			if obj(out["dns"])["listen"] != "0.0.0.0:1053" || obj(out["tun"])["enable"] != (mode == "tun") {
				t.Fatal("capture fields must remain controlled")
			}
			if !same(obj(out["dns"])["nameserver-policy"], obj(config["dns"])["nameserver-policy"]) {
				t.Fatal("custom DNS policy was changed")
			}
			if !same(obj(out["sniffer"])["sniff"], obj(config["sniffer"])["sniff"]) {
				t.Fatal("nested sniffer config was changed")
			}
			if canonical(config) != before {
				t.Fatal("source config was mutated")
			}
		})
	}
}
func TestNormalizationLocalPorts(t *testing.T) {
	for _, mode := range []string{"tproxy", "tun", "off"} {
		for _, tc := range []struct {
			name  string
			field string
			value any
			valid bool
		}{
			{"custom", "mixed-port", 18082, true},
			{"string", "mixed-port", "18082", true},
			{"disabled", "mixed-port", 0, true},
			{"duplicate", "mixed-port", 18080, false},
			{"dns", "mixed-port", 1053, false},
			{"dns_string", "port", "1053", false},
			{"controller", "socks-port", json.Number("7788"), false},
			{"tproxy", "mixed-port", 7895, mode != "tproxy"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				config := map[string]any{"port": 18080, "socks-port": 18081, "mixed-port": 18082}
				config[tc.field] = tc.value
				before := canonical(config)
				_, err := normalizeConfig(config, map[string]string{"traffic_mode": mode}, nil)
				if (err == nil) != tc.valid {
					t.Fatalf("valid=%v: %v", tc.valid, err)
				}
				if !tc.valid && code(err) != "local_port_conflict" {
					t.Fatal(err)
				}
				if canonical(config) != before {
					t.Fatal("source config was mutated")
				}
			})
		}
	}
}

// stack 是受控键：tun 模式下必须等于 options.tun_stack，tproxy/off 模式下不能残留用户值。
// 这条不依赖 tests/gist-sync/normalize-reference.js，避免参考实现与生产代码一起漂移。
func TestControlledTunStack(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"tun":   map[string]any{"enable": true, "stack": "system"},
			"rules": []any{"MATCH,DIRECT"},
		}
	}
	for _, mode := range []string{"tun"} {
		for _, stack := range []string{"mixed", "gvisor", "system", "mips"} {
			got, err := normalizeConfig(base(), map[string]string{"traffic_mode": mode, "ipv6": "off", "tun_stack": stack}, nil)
			if err != nil {
				t.Fatalf("%s/%s: %v", mode, stack, err)
			}
			if v := fmt.Sprint(obj(got["tun"])["stack"]); v != stack {
				t.Fatalf("%s/%s: 用户 stack 未被覆盖，得到 %s", mode, stack, v)
			}
		}
	}
	for _, mode := range []string{"tproxy", "off"} {
		got, err := normalizeConfig(base(), map[string]string{"traffic_mode": mode, "ipv6": "off"}, nil)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if v, ok := obj(got["tun"])["stack"]; ok {
			t.Fatalf("%s: 不应保留 tun.stack，得到 %v", mode, v)
		}
	}
}

func TestJSONGuards(t *testing.T) {
	for _, s := range []string{`{"a":1,"a":2}`, `{} {}`, `{"n":9007199254740992}`, `{"n":NaN}`} {
		if _, e := parseJSON([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
	a, _ := parseJSON([]byte(`{"x":1.0}`))
	b, _ := parseJSON([]byte(`{"x":1}`))
	if !same(a, b) {
		t.Fatal("cosmetic numeric change")
	}
}
func TestPrivateSelection(t *testing.T) {
	for name, p := range map[string]map[string]any{"direct": {"Proxy": map[string]any{"now": "DIRECT"}}, "cycle": {"Proxy": map[string]any{"now": "Proxy"}}, "unloaded": {}, "unselected": {"Proxy": map[string]any{"type": "LoadBalance", "all": []any{"node"}}}} {
		t.Run(name, func(t *testing.T) {
			if resolveSelection(p, "Proxy") == nil {
				t.Fatal("unsafe selection")
			}
		})
	}
	if e := resolveSelection(map[string]any{"Proxy": map[string]any{"now": "node"}, "node": map[string]any{"type": "Shadowsocks"}}, "Proxy"); e != nil {
		t.Fatal(e)
	}
	proxies := map[string]any{"node": map[string]any{"type": "Shadowsocks"}}
	for i := 63; i >= 0; i-- {
		next := "node"
		if i < 63 {
			next = fmt.Sprintf("group%d", i+1)
		}
		proxies[fmt.Sprintf("group%d", i)] = map[string]any{"now": next}
	}
	if e := resolveSelection(proxies, "group0"); e != nil {
		t.Fatal("acyclic selection rejected", e)
	}
	proxies["group63"] = map[string]any{"now": "group0"}
	if e := resolveSelection(proxies, "group0"); code(e) != "private_route_selection_cycle" {
		t.Fatal("deep cycle accepted", e)
	}
}

func TestNormalizationLongPrivatePolicy(t *testing.T) {
	policy := strings.Repeat("Proxy", 40)
	config := map[string]any{"proxy-groups": []any{map[string]any{"name": policy, "type": "select", "proxies": []any{"node"}}}, "rules": []any{"MATCH,DIRECT"}}
	if _, e := normalizeConfig(config, map[string]string{"traffic_mode": "tproxy", "private_route_enabled": "on", "private_route_cidrs": "192.168.250.0/24", "private_route_policy": policy}, nil); e != nil {
		t.Fatal("policy supported by the frontend was rejected", e)
	}
}

func TestFinalReviewConfigBoundaries(t *testing.T) {
	for _, mode := range []string{"tproxy", "tun", "off"} {
		for _, ipv6 := range []string{"off", "on"} {
			for _, tc := range []struct {
				name   string
				config map[string]any
				check  func(*testing.T, map[string]any)
			}{
				{"explicit_rule_proxy", map[string]any{"rule-providers": map[string]any{"custom": map[string]any{"type": "http", "proxy": "Proxy"}}}, func(t *testing.T, got map[string]any) {
					if obj(obj(got["rule-providers"])["custom"])["proxy"] != "Proxy" {
						t.Fatal("explicit download proxy was overwritten")
					}
				}},
				{"default_port_conflict", map[string]any{"mixed-port": 7890}, func(t *testing.T, got map[string]any) {
					if numeric(got["port"]) != 0 || numeric(got["mixed-port"]) != 7890 {
						t.Fatal("implicit listener must yield to the explicit listener")
					}
				}},
				{"null_collections", map[string]any{"proxies": nil, "proxy-groups": nil, "rules": nil}, func(t *testing.T, got map[string]any) {
					for _, k := range []string{"proxies", "proxy-groups", "rules"} {
						if !has(got, k) || got[k] != nil {
							t.Fatalf("%s null changed", k)
						}
					}
				}},
				{"null_maps", map[string]any{"sniffer": nil, "profile": nil}, func(t *testing.T, got map[string]any) {
					for _, k := range []string{"sniffer", "profile"} {
						if !has(got, k) || got[k] != nil {
							t.Fatalf("%s null changed", k)
						}
					}
				}},
			} {
				t.Run(mode+"/"+ipv6+"/"+tc.name, func(t *testing.T) {
					before := canonical(tc.config)
					options := map[string]string{"traffic_mode": mode, "ipv6": ipv6}
					got, err := normalizeConfig(tc.config, options, nil)
					if err != nil {
						t.Fatal(err)
					}
					tc.check(t, got)
					again, err := normalizeConfig(got, options, nil)
					if err != nil || !same(got, again) {
						t.Fatalf("not idempotent: %v", err)
					}
					if canonical(tc.config) != before {
						t.Fatal("input mutated")
					}
				})
			}
		}
	}
}

func TestNormalizeStripsForbiddenTopKeysAndTunIpv6OnIPv4(t *testing.T) {
	cfg := map[string]any{
		"interface-name":          "eth0",
		"routing-mark":            100,
		"external-controller-tls": "0.0.0.0:9999",
		"external-ui-name":        "zashboard",
		"tun":                     map[string]any{"inet6-address": []any{"fd00::1/126"}, "mtu": 1450},
		"rule-providers":          map[string]any{"blank": map[string]any{"type": "http", "proxy": "   "}},
	}
	got, err := normalizeConfig(cfg, map[string]string{"traffic_mode": "tun", "ipv6": "off"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"interface-name", "routing-mark", "external-controller-tls", "external-ui-name"} {
		if has(got, k) {
			t.Fatalf("forbidden top key %q was retained", k)
		}
	}
	if has(obj(got["tun"]), "inet6-address") {
		t.Fatal("tun.inet6-address must be removed when IPv6 is off")
	}
	if obj(obj(got["rule-providers"])["blank"])["proxy"] != "DIRECT" {
		t.Fatal("blank rule-provider proxy must default to DIRECT")
	}
	badMtu := map[string]any{"tun": map[string]any{"mtu": 900}}
	if _, err := normalizeConfig(badMtu, map[string]string{"traffic_mode": "tun", "ipv6": "off"}, nil); err == nil {
		t.Fatal("expected invalid tun.mtu error")
	}
}

func TestNormalizeRejectsPrivateRouteOverlappingTunIPv6(t *testing.T) {
	cfg := map[string]any{
		"tun": map[string]any{"inet6-address": []any{"fd00:1234::1/126"}},
	}
	opts := map[string]string{
		"traffic_mode": "tun", "ipv6": "on", "private_route_enabled": "on",
		"private_route_cidrs": "fd00:1234::/126", "private_route_policy": "Proxy",
	}
	if _, err := normalizeConfig(cfg, opts, []string{"192.168.0.1/24"}); code(err) != "private_route_connected_overlap" {
		t.Fatalf("expected a TUN overlap, got %v", err)
	}
}
