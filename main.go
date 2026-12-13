package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"

var (
	schemes        = regexp.MustCompile(`^(vless|vmess|trojan|ss|ssr|hysteria|hysteria2|hy2|tuic|wireguard|wg|socks|socks5|http|https)://`)
	label          = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	base64Alphabet = strings.NewReplacer("-", "+", "_", "/")
)

func decode(raw string) string {
	b, err := base64.RawStdEncoding.DecodeString(base64Alphabet.Replace(strings.TrimRight(raw, "=")))
	if err != nil || !utf8.Valid(b) {
		return ""
	}
	return string(b)
}

func allowedHost(host string) bool {
	if strings.Trim(host, "0123456789.") == "" {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is4()
	}
	domain, err := idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
	if err != nil || len(domain) > 253 {
		return false
	}
	for part := range strings.SplitSeq(domain, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func vmessKey(raw string) string {
	var data map[string]any
	if json.Unmarshal([]byte(decode(raw)), &data) != nil {
		return ""
	}
	host, _ := data["add"].(string)
	if !allowedHost(host) {
		return ""
	}
	for _, k := range strings.Fields("ps name test_name nation survived_passes serverDescription v") {
		delete(data, k)
	}
	data["add"] = strings.ToLower(host)
	data["port"] = fmt.Sprint(data["port"])
	for k, value := range map[string]string{"aid": "0", "net": "tcp", "type": "none", "scy": "auto", "tls": "none"} {
		if data[k] == nil || data[k] == "" {
			data[k] = value
		}
	}
	data["aid"] = fmt.Sprint(data["aid"])
	for _, k := range strings.Fields("sni host path alpn fp pcs vcn") {
		if data[k] == nil || data[k] == "" {
			delete(data, k)
		}
	}
	key, _ := json.Marshal(data)
	return "vmess:" + string(key)
}

// An empty key rejects the endpoint. Keep opaque links verbatim if only
// their host can be validated.
func configKey(link string) string {
	scheme, raw, _ := strings.Cut(link, "://")
	if scheme == "vmess" && !strings.Contains(raw, "@") {
		return vmessKey(raw)
	}
	if scheme == "ssr" {
		endpoint, _, _ := strings.Cut(decode(raw), "/?")
		parts := strings.Split(endpoint, ":")
		if len(parts) != 6 || !allowedHost(parts[0]) {
			return ""
		}
		return link
	}
	if scheme == "hy2" {
		scheme = "hysteria2"
	}
	endpoint, query, _ := strings.Cut(raw, "?")
	if scheme == "ss" && !strings.Contains(endpoint, "@") {
		endpoint = decode(endpoint)
		if !strings.Contains(endpoint, "@") {
			return ""
		}
	}
	var auth string
	// Shadowsocks passwords can contain unescaped Base64 slashes.
	if i := strings.LastIndexByte(endpoint, '@'); i >= 0 && (scheme == "ss" || !strings.Contains(endpoint[:i], "/")) {
		auth, endpoint = endpoint[:i], endpoint[i+1:]
	}
	authority, path, _ := strings.Cut(endpoint, "/")
	host, port, hasPort := strings.Cut(authority, ":")
	if !allowedHost(host) || strings.Contains(port, ":") {
		return ""
	}
	if scheme == "http" || scheme == "https" {
		return link
	}
	if hasPort && port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return link
		}
		port = strconv.Itoa(int(n))
	}
	auth, err := url.PathUnescape(auth)
	if err != nil {
		return link
	}
	if scheme == "ss" && !strings.Contains(auth, ":") {
		if decoded := decode(auth); strings.Contains(decoded, ":") {
			auth = decoded
		}
	}
	params, err := url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
	if err != nil {
		return link
	}
	if scheme == "vless" {
		for k, value := range map[string]string{"type": "tcp", "encryption": "none", "security": "none", "headerType": "none"} {
			if len(params[k]) == 1 && params.Get(k) == value {
				params.Del(k)
			}
		}
	}
	key, _ := json.Marshal([]string{scheme, strings.ToLower(host), port, auth, path, params.Encode()})
	return string(key)
}

type merger struct {
	seen  map[string]bool
	links []string
}

func (m *merger) add(body string) {
	if !strings.Contains(body, "://") {
		body = decode(strings.Join(strings.Fields(body), ""))
	}
	for line := range strings.Lines(body) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for token := range strings.FieldsSeq(line) {
			if !schemes.MatchString(token) {
				continue
			}
			link, _, _ := strings.Cut(token, "#")
			if prefix, query, ok := strings.Cut(link, "?"); ok {
				link = prefix + "?" + strings.ReplaceAll(query, "&amp;", "&")
			}
			key := configKey(link)
			if key != "" && !m.seen[key] {
				m.seen[key] = true
				m.links = append(m.links, link)
			}
		}
	}
}

func fetch(client *http.Client, source string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	return strings.ToValidUTF8(string(body), "\uFFFD"), err
}

func run() error {
	sources, err := os.ReadFile("sources.txt")
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	m := merger{seen: make(map[string]bool)}
	for line := range strings.Lines(string(sources)) {
		source := strings.TrimSpace(line)
		if source == "" || strings.HasPrefix(source, "#") {
			continue
		}
		body, err := fetch(client, source)
		if err != nil {
			fmt.Printf("[skip] %s: %v\n", source, err)
			continue
		}
		before := len(m.links)
		m.add(body)
		fmt.Printf("[ok] %s: +%d\n", source, len(m.links)-before)
	}
	if len(m.links) == 0 {
		return fmt.Errorf("no IPv4 or domain endpoints found; keeping previous merged.txt")
	}
	out := []byte(strings.Join(m.links, "\n") + "\n")
	if err := os.WriteFile("merged.txt.tmp", out, 0644); err != nil {
		return err
	}
	fmt.Println("total:", len(m.links))
	return os.Rename("merged.txt.tmp", "merged.txt")
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
