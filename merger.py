#!/usr/bin/env python3
"""Fetch several VPN subscriptions, merge and dedupe them into merged.txt."""
import base64
import ipaddress
import json
import re
import sys
import urllib.request
from urllib.parse import urlsplit

SOURCES_FILE = "sources.txt"
OUTPUT_FILE = "merged.txt"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "ssr://", "hysteria://",
           "hysteria2://", "hy2://", "tuic://", "wireguard://", "wg://",
           "socks://", "socks5://", "http://", "https://")


def read_sources():
    urls = []
    with open(SOURCES_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8", "replace")


def decode_body(body):
    text = body.strip()
    if "://" in text:
        return text
    compact = re.sub(r"\s+", "", text)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(compact + "=" * (-len(compact) % 4)).decode("utf-8")
            if "://" in decoded:
                return decoded
        except Exception:
            pass
    return text


def normalize(line):
    """Key for dedupe: the config without its human-readable name."""
    if line.startswith("vmess://"):
        try:
            raw = line[len("vmess://"):].split("#", 1)[0]
            data = json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))
            data.pop("ps", None)
            return "vmess://" + json.dumps(data, sort_keys=True, separators=(",", ":"))
        except Exception:
            pass
    return line.split("#", 1)[0].rstrip("/").strip()


def allowed_endpoint(config):
    scheme, payload = config.split("://", 1)
    try:
        if scheme == "ssr":
            decoded = base64.urlsafe_b64decode(payload + "===").decode()
            host = decoded.split("/?", 1)[0].rsplit(":", 5)[0]
        elif scheme == "vmess" and "@" not in payload:
            host = json.loads(base64.b64decode(payload.replace("-", "+").replace("_", "/") + "==="))["add"]
        elif scheme == "ss" and "@" not in payload:
            decoded = base64.b64decode(payload.split("?", 1)[0].replace("-", "+").replace("_", "/") + "===").decode()
            host = urlsplit("//" + decoded.rsplit("@", 1)[1]).hostname
        else:
            host = urlsplit(config).hostname
        if not isinstance(host, str) or not host:
            return False
        if re.fullmatch(r"[0-9.]+", host):
            return bool(ipaddress.IPv4Address(host))
        domain = host.removesuffix(".").encode("idna").decode("ascii")
        return len(domain) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in domain.split(".")
        )
    except (ValueError, KeyError, TypeError, IndexError):
        return False


def scan(text):
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        for token in raw.split():
            if token.startswith(SCHEMES):
                yield token.split("#", 1)[0].strip()


def main():
    urls = read_sources()
    if not urls:
        sys.exit("sources.txt is empty")
    seen, result = set(), []
    for url in urls:
        try:
            body = decode_body(fetch(url))
        except Exception as exc:
            print(f"[skip] {url}: {exc}")
            continue
        before = len(result)
        for config in scan(body):
            if not allowed_endpoint(config):
                continue
            key = normalize(config)
            if not key or key in seen:
                continue
            seen.add(key)
            result.append(config)
        print(f"[ok] {url}: +{len(result) - before}")
    if not result:
        sys.exit("No IPv4 or domain endpoints found; keeping previous merged.txt")
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(result) + "\n")
    print(f"total: {len(result)}")


if __name__ == "__main__":
    main()
