package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func encoded(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func TestEndpoints(t *testing.T) {
	for _, link := range []string{
		"vless://user@192.0.2.1:443?sni=example.org",
		"vless://user@пример.рф:443",
		"vmess://" + encoded(`{"add":"example.org"}`),
		"ss://" + encoded("method:pass@192.0.2.1:443"),
		"ss://method:key:a/b@192.0.2.1:443",
		"ssr://" + encoded("192.0.2.1:443:origin:method:plain:cHc"),
	} {
		if configKey(link) == "" {
			t.Errorf("rejected %s", link)
		}
	}
	for _, link := range []string{
		"vless://user@[2001:db8::1]:443?sni=192.0.2.1",
		"vless://user@256.0.0.1:443",
		"vless://user@-invalid.org:443",
		"vmess://" + encoded(`{"add":"2001:db8::1"}`),
		"vmess://invalid",
		"ss://method:key:a/b@[2001:db8::1]:443",
	} {
		if configKey(link) != "" {
			t.Errorf("accepted %s", link)
		}
	}
}

func TestDedupe(t *testing.T) {
	link := "vless://user@EXAMPLE.org:443?path=%2Fa&type=ws&sni=a.org"
	vm := "vmess://" + encoded(`{"add":"example.org","port":443,"id":"user","ps":"one"}`)
	for _, pair := range [][2]string{
		{link, "vless://user@example.org:443/?type=ws&sni=a.org&path=/a&encryption=none"},
		{vm, "vmess://" + encoded(`{"add":"example.org","port":"443","id":"user","name":"copy","aid":"0","net":"tcp","tls":""}`)},
		{"ss://" + encoded("method:pass@a.org:80"), "ss://" + encoded("method:pass") + "@a.org:80"},
		{"ss://method:a/b@a.org:80", "ss://" + encoded("method:a/b") + "@a.org:80"},
		{"hy2://pass@a.org:443", "hysteria2://pass@a.org:443"},
	} {
		if configKey(pair[0]) == "" || configKey(pair[0]) != configKey(pair[1]) {
			t.Errorf("missed duplicate: %v", pair)
		}
	}
	for old, replacement := range map[string]string{"user": "other", "443": "8443", "ws": "tcp", "a.org": "b.org", "%2Fa": "/b"} {
		if configKey(link) == configKey(strings.Replace(link, old, replacement, 1)) {
			t.Errorf("ignored %s", old)
		}
	}
	for _, option := range []string{"security=tls", "pbk=key", "host=b.org", "allowInsecure=1"} {
		if configKey(link) == configKey(link+"&"+option) {
			t.Errorf("ignored %s", option)
		}
	}
	for _, fields := range []string{`"id":"other"`, `"id":"user","tls":"tls"`} {
		if configKey(vm) == configKey("vmess://"+encoded(`{"add":"example.org","port":443,`+fields+`}`)) {
			t.Errorf("ignored %s", fields)
		}
	}
}

func TestRun(t *testing.T) {
	t.Chdir(t.TempDir())
	const first = "vless://u@example.org:443?type=ws&sni=a.org"
	const second = "trojan://p@example.org:443"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			w.Write([]byte("# " + second + "\n" + strings.ReplaceAll(first, "&", "&amp;") + "#name"))
		case "/encoded":
			w.Write([]byte(encoded("vless://u@example.org:443?sni=a.org&type=ws " + second)))
		default:
			http.Error(w, "unavailable", 503)
		}
	}))
	defer server.Close()
	sources := server.URL + "/plain\n" + server.URL + "/missing\n" + server.URL + "/encoded"
	for _, input := range []string{sources, server.URL + "/missing"} {
		if err := os.WriteFile("sources.txt", []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := run(); (err == nil) != (input == sources) {
			t.Fatalf("unexpected result: %v", err)
		}
		got, err := os.ReadFile("merged.txt")
		if err != nil || string(got) != first+"\n"+second+"\n" {
			t.Fatalf("unexpected output %q: %v", got, err)
		}
	}
}
