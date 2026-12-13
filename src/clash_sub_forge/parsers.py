"""Parsers that turn subscription entries into Clash/mihomo proxy dicts.

Supported input formats:
  - Clash YAML documents (a mapping with a ``proxies`` list)
  - base64-encoded URI lists (the classic v2ray subscription format)
  - plain URI lines

Supported URI schemes: ss, vmess, vless, trojan, hysteria2 (hy2), tuic.

Safety filters applied while parsing:
  - private / loopback / link-local hosts are dropped;
  - VLESS REALITY nodes whose public key is not valid base64 for 32 bytes
    are dropped, because one garbage key makes mihomo reject the whole
    config file;
  - REALITY short-ids that are not short hex strings are dropped.
"""
import base64
import json
import re
import urllib.parse

import yaml

SKIP_HOSTS = ("localhost",)
PRIVATE_RE = re.compile(
    r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0|"
    r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|::1|\[?fe80|\[?fc00|\[?fd)"
)

TCP_TYPES = {"ss", "vmess", "vless", "trojan"}
UDP_TYPES = {"hysteria2", "tuic"}
SUPPORTED_TYPES = TCP_TYPES | UDP_TYPES


def b64decode(s):
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def clean_name(name, fallback):
    name = (name or "").strip()
    name = re.sub(r"\s+", " ", name)
    if not name:
        name = fallback
    return name[:60]


def is_private(host):
    h = host.strip("[]").lower()
    if h in SKIP_HOSTS or h.endswith(".local"):
        return True
    return bool(PRIVATE_RE.match(h))


def parse_vmess(uri):
    try:
        data = json.loads(b64decode(uri[8:]).decode("utf-8", "ignore"))
    except Exception:
        return None
    host, port = data.get("add", ""), int(data.get("port", 0) or 0)
    if not host or not port or is_private(host):
        return None
    p = {"name": clean_name(data.get("ps"), f"vmess-{host}:{port}"),
         "type": "vmess", "server": host, "port": port,
         "uuid": data.get("id", ""), "alterId": int(data.get("aid", 0) or 0),
         "cipher": "auto", "udp": True}
    if data.get("tls") in ("tls", True):
        p["tls"] = True
        if data.get("sni"):
            p["servername"] = data["sni"]
    net = (data.get("net") or "tcp").lower()
    if net != "tcp":
        p["network"] = net
        if net == "ws":
            opts = {"path": data.get("path", "/") or "/"}
            if data.get("host"):
                opts["headers"] = {"Host": data["host"]}
            p["ws-opts"] = opts
        elif net == "grpc":
            p["grpc-opts"] = {"grpc-service-name": data.get("path", "") or ""}
    return p


def parse_vless(uri):
    try:
        u = urllib.parse.urlparse(uri)
        qs = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": (qs.get(k, [d]) or [d])[0]
    except Exception:
        return None
    host, port = u.hostname or "", u.port or 0
    if not host or not port or is_private(host):
        return None
    uuid = urllib.parse.unquote(u.username or "")
    if not uuid:
        return None
    p = {"name": clean_name(urllib.parse.unquote(u.fragment or ""), f"vless-{host}:{port}"),
         "type": "vless", "server": host, "port": port, "uuid": uuid, "udp": True}
    sec = g("security", "")
    if sec == "tls":
        p["tls"] = True
        if g("sni"):
            p["servername"] = g("sni")
        if g("fp"):
            p["fingerprint"] = g("fp")
        if g("alpn"):
            p["alpn"] = g("alpn").split(",")
    elif sec == "reality":
        p["tls"] = True
        if g("sni"):
            p["servername"] = g("sni")
        if g("fp"):
            p["fingerprint"] = g("fp")
        pbk = g("pbk")
        sid = g("sid")
        # REALITY public key must be base64 for 32 bytes; garbage values
        # (e.g. pbk=enabled) make mihomo refuse the whole config -> drop node.
        try:
            raw = b64decode(pbk)
            if len(raw) != 32:
                return None
        except Exception:
            return None
        if sid and (len(sid) > 16 or not re.fullmatch(r"[0-9a-fA-F]+", sid)):
            return None
        p["reality-opts"] = {"public-key": pbk, "short-id": sid}
    flow = g("flow")
    if flow:
        p["flow"] = flow
    typ = (g("type", "tcp") or "tcp").lower()
    if typ != "tcp":
        p["network"] = typ
        if typ == "ws":
            opts = {"path": g("path", "/") or "/"}
            if g("host"):
                opts["headers"] = {"Host": g("host")}
            p["ws-opts"] = opts
        elif typ == "grpc":
            p["grpc-opts"] = {"grpc-service-name": g("serviceName", "")}
    return p


def parse_trojan(uri):
    try:
        u = urllib.parse.urlparse(uri)
        qs = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": (qs.get(k, [d]) or [d])[0]
    except Exception:
        return None
    host, port = u.hostname or "", u.port or 0
    if not host or not port or is_private(host):
        return None
    pwd = urllib.parse.unquote(u.username or "")
    if not pwd:
        return None
    p = {"name": clean_name(urllib.parse.unquote(u.fragment or ""), f"trojan-{host}:{port}"),
         "type": "trojan", "server": host, "port": port, "password": pwd, "udp": True}
    if g("sni"):
        p["sni"] = g("sni")
    if g("alpn"):
        p["alpn"] = g("alpn").split(",")
    if g("allowInsecure") == "1":
        p["skip-cert-verify"] = True
    typ = (g("type", "tcp") or "tcp").lower()
    if typ != "tcp":
        p["network"] = typ
        if typ == "ws":
            opts = {"path": g("path", "/") or "/"}
            if g("host"):
                opts["headers"] = {"Host": g("host")}
            p["ws-opts"] = opts
        elif typ == "grpc":
            p["grpc-opts"] = {"grpc-service-name": g("serviceName", "")}
    return p


def parse_ss(uri):
    try:
        body = uri[5:]
        frag = ""
        if "#" in body:
            body, frag = body.split("#", 1)
        name = urllib.parse.unquote(frag)
        if "@" in body:
            info_b64, hostport = body.rsplit("@", 1)
            try:
                info = b64decode(info_b64).decode("utf-8", "ignore")
            except Exception:
                info = urllib.parse.unquote(info_b64)
            if ":" not in info:
                return None
            method, password = info.split(":", 1)
            hostport = urllib.parse.unquote(hostport)
        else:
            try:
                decoded = b64decode(body).decode("utf-8", "ignore")
            except Exception:
                return None
            if "@" not in decoded:
                return None
            info, hostport = decoded.rsplit("@", 1)
            if ":" not in info:
                return None
            method, password = info.split(":", 1)
        if "?" in hostport:
            hostport = hostport.split("?", 1)[0]
        if ":" not in hostport:
            return None
        host, port_s = hostport.rsplit(":", 1)
        host = host.strip("[]")
        port = int(port_s)
        if not host or not port or is_private(host):
            return None
        if "plugin" in uri.lower():
            return None
        return {"name": clean_name(name, f"ss-{host}:{port}"),
                "type": "ss", "server": host, "port": port,
                "cipher": method, "password": password, "udp": True}
    except Exception:
        return None


def parse_hysteria2(uri):
    try:
        u = urllib.parse.urlparse(uri)
        qs = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": (qs.get(k, [d]) or [d])[0]
    except Exception:
        return None
    host, port = u.hostname or "", u.port or 0
    if not host or not port or is_private(host):
        return None
    pwd = urllib.parse.unquote(u.username or "")
    if not pwd:
        return None
    p = {"name": clean_name(urllib.parse.unquote(u.fragment or ""), f"hy2-{host}:{port}"),
         "type": "hysteria2", "server": host, "port": port,
         "password": pwd, "udp": True}
    if g("sni"):
        p["sni"] = g("sni")
    if g("insecure") == "1":
        p["skip-cert-verify"] = True
    obfs = g("obfs")
    if obfs:
        p["obfs"] = obfs
        if g("obfs-password"):
            p["obfs-password"] = g("obfs-password")
    return p


def parse_tuic(uri):
    try:
        u = urllib.parse.urlparse(uri)
        qs = urllib.parse.parse_qs(u.query)
        g = lambda k, d="": (qs.get(k, [d]) or [d])[0]
    except Exception:
        return None
    host, port = u.hostname or "", u.port or 0
    if not host or not port or is_private(host):
        return None
    uuid = urllib.parse.unquote(u.username or "")
    pwd = urllib.parse.unquote(u.password or "")
    if not uuid or not pwd:
        return None
    p = {"name": clean_name(urllib.parse.unquote(u.fragment or ""), f"tuic-{host}:{port}"),
         "type": "tuic", "server": host, "port": port,
         "uuid": uuid, "password": pwd, "udp": True}
    if g("sni"):
        p["sni"] = g("sni")
    if g("alpn"):
        p["alpn"] = g("alpn").split(",")
    if g("allowInsecure") == "1":
        p["skip-cert-verify"] = True
    return p


PARSERS = {
    "vmess://": parse_vmess,
    "vless://": parse_vless,
    "trojan://": parse_trojan,
    "ss://": parse_ss,
    "hysteria2://": parse_hysteria2,
    "hy2://": parse_hysteria2,
    "tuic://": parse_tuic,
}



def parse_uri_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    for prefix, fn in PARSERS.items():
        if line.lower().startswith(prefix):
            return fn(line)
    return None


def dedup_key(p):
    cred = p.get("uuid") or p.get("password") or ""
    return (p["type"], p["server"].lower(), p["port"], cred)




def parse_yaml_proxies(text):
    """Yield proxy dicts from a Clash YAML document."""
    doc = yaml.safe_load(text) or {}
    for proxy in doc.get("proxies", []) or []:
        if not isinstance(proxy, dict):
            continue
        if proxy.get("type") not in SUPPORTED_TYPES:
            continue
        if not proxy.get("server") or not proxy.get("port"):
            continue
        if is_private(str(proxy["server"])):
            continue
        proxy = dict(proxy)
        proxy["port"] = int(proxy["port"])
        proxy["udp"] = True
        proxy["name"] = clean_name(
            str(proxy.get("name", "")),
            f"{proxy['type']}-{proxy['server']}:{proxy['port']}",
        )
        yield proxy


def parse_uri_lines(text):
    """Yield proxy dicts from plain URI lines."""
    for line in text.splitlines():
        proxy = parse_uri_line(line)
        if proxy is not None:
            yield proxy


def parse_b64_list(text):
    """Yield proxy dicts from a base64-encoded URI list."""
    decoded = b64decode(text).decode("utf-8", "ignore")
    yield from parse_uri_lines(decoded)


PARSERS_BY_FORMAT = {
    "yaml": parse_yaml_proxies,
    "b64list": parse_b64_list,
    "lines": parse_uri_lines,
}
