import base64
import json
import unittest

from clash_sub_forge.parsers import (parse_b64_list, parse_uri_line,
                                     parse_yaml_proxies)


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


class TestUriParsers(unittest.TestCase):
    def test_ss(self):
        uri = "ss://" + b64("aes-256-gcm:secret") + "@example.com:8388#node-a"
        proxy = parse_uri_line(uri)
        self.assertEqual(proxy["type"], "ss")
        self.assertEqual(proxy["server"], "example.com")
        self.assertEqual(proxy["password"], "secret")
        self.assertEqual(proxy["name"], "node-a")

    def test_vmess(self):
        payload = {"ps": "vm", "add": "example.com", "port": "443",
                   "id": "11111111-2222-3333-4444-555555555555",
                   "aid": "0", "net": "ws", "tls": "tls", "sni": "example.com",
                   "path": "/ws", "host": "example.com"}
        proxy = parse_uri_line("vmess://" + b64(json.dumps(payload)))
        self.assertEqual(proxy["type"], "vmess")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["network"], "ws")

    def test_vless_reality_valid_key(self):
        key = base64.urlsafe_b64encode(b"\x01" * 32).decode().rstrip("=")
        uri = (f"vless://11111111-2222-3333-4444-555555555555@example.com:443"
               f"?security=reality&sni=example.com&pbk={key}&sid=08#node")
        proxy = parse_uri_line(uri)
        self.assertEqual(proxy["reality-opts"]["short-id"], "08")

    def test_vless_reality_garbage_key_dropped(self):
        # One garbage REALITY key makes mihomo reject the whole config.
        uri = ("vless://11111111-2222-3333-4444-555555555555@example.com:443"
               "?security=reality&pbk=enabled#node")
        self.assertIsNone(parse_uri_line(uri))

    def test_trojan_and_hysteria2(self):
        trojan = parse_uri_line("trojan://pw@example.com:443?sni=example.com#t")
        self.assertEqual(trojan["type"], "trojan")
        hy2 = parse_uri_line("hysteria2://pw@example.com:443?sni=example.com#h")
        self.assertEqual(hy2["type"], "hysteria2")

    def test_private_hosts_dropped(self):
        self.assertIsNone(parse_uri_line("trojan://pw@192.168.1.1:443#x"))
        self.assertIsNone(parse_uri_line("trojan://pw@127.0.0.1:443#x"))
        self.assertIsNone(parse_uri_line("trojan://pw@localhost:443#x"))


class TestListFormats(unittest.TestCase):
    def test_b64_list(self):
        lines = "trojan://pw@example.com:443#a\ntrojan://pw@example.org:443#b\n"
        proxies = list(parse_b64_list(b64(lines)))
        self.assertEqual(len(proxies), 2)

    def test_yaml_proxies(self):
        text = """
proxies:
  - name: a
    type: ss
    server: example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: b
    type: http
    server: example.com
    port: 8080
  - name: c
    type: trojan
    server: 10.0.0.1
    port: 443
    password: pw
"""
        proxies = list(parse_yaml_proxies(text))
        self.assertEqual([p["name"] for p in proxies], ["a"])


if __name__ == "__main__":
    unittest.main()
