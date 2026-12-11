import base64
from merger import allowed_endpoint


def encoded(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


assert allowed_endpoint("vless://user@192.0.2.1:443?sni=example.org")
assert not allowed_endpoint("vless://user@[2001:db8::1]:443?sni=192.0.2.1")
assert allowed_endpoint("vless://user@example.org:443")
assert allowed_endpoint("vmess://" + encoded('{"add":"example.org"}'))
assert not allowed_endpoint("vmess://" + encoded('{"add":"2001:db8::1"}'))
assert allowed_endpoint("ss://" + encoded("method:pass@192.0.2.1:443"))
assert allowed_endpoint("ssr://" + encoded("192.0.2.1:443:origin:method:plain:cHc"))
