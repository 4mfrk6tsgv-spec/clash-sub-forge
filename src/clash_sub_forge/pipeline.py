"""The aggregation pipeline: fetch -> parse -> test configs -> build.

Design rules learned from running this daily for a month:

1. Never publish an empty or unverified subscription. If a run finds
   zero alive nodes, the previous output file is left untouched.
2. Delay tests are not enough. mihomo's /delay endpoint only requires
   *some* HTTP response, so a node answering 400 still looks alive.
   The build step therefore also excludes nodes that failed a real
   HTTP 204 check, including failures recorded in earlier rounds
   (a cumulative bad-node file), so bad nodes cannot creep back in
   as replacements in a later round.
3. Liveness must be measured from a network position you trust.
   Testing from behind a transparent proxy produces false positives;
   run the mihomo delay/status checks on a clean-egress host.
"""
import datetime
import json
import os
import urllib.request
from collections import Counter

from .parsers import PARSERS_BY_FORMAT, TCP_TYPES, dedup_key
from .yamlutil import dump_yaml

DEFAULT_CAPS = {"trojan": 25, "vmess": 20, "ss": 15, "vless": 15, "hysteria2": 5}
DEFAULT_MAX_DELAY_MS = 2000
SELECT_GROUP = "🔰 节点选择"
AUTO_GROUP = "♻️ 自动选择"
TEST_URL = "http://www.gstatic.com/generate_204"


def expand_date_placeholders(url, today=None):
    """Expand {date} (YYYY-MM-DD) and {date_compact} (YYYYMMDD) in a URL."""
    today = today or datetime.date.today()
    return (url.replace("{date_compact}", today.strftime("%Y%m%d"))
               .replace("{date}", today.isoformat()))


def fetch_sources(sources, out_dir, timeout=30):
    """Download each configured source into out_dir/<name>.raw.

    A failed or empty download never overwrites the previous raw file.
    Returns a list of per-source result dicts.
    """
    os.makedirs(out_dir, exist_ok=True)
    results = []
    for source in sources:
        name = source["name"]
        path = os.path.join(out_dir, f"{name}.raw")
        if source.get("path"):
            results.append({"name": name, "status": "local", "path": source["path"]})
            continue
        url = expand_date_placeholders(source["url"])
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "clash-sub-forge"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read()
            if not data.strip():
                raise ValueError("empty response")
            tmp_path = path + ".tmp"
            with open(tmp_path, "wb") as f:
                f.write(data)
            os.replace(tmp_path, path)
            results.append({"name": name, "status": "ok", "bytes": len(data), "path": path})
        except Exception as exc:  # keep yesterday's file, report, move on
            results.append({"name": name, "status": "error", "error": str(exc), "path": path})
    return results


def parse_sources(sources, raw_dir):
    """Parse and deduplicate all configured sources.

    Returns (candidates, stats). Each candidate is
    {"proxy": {...}, "source": name, "testable": bool} where testable
    marks TCP-based types that a delay test can verify.
    """
    seen = {}
    stats = {}
    for source in sources:
        name = source["name"]
        fmt = source.get("format", "lines")
        if fmt not in PARSERS_BY_FORMAT:
            raise ValueError(f"source {name}: unknown format {fmt!r} "
                             f"(expected one of {sorted(PARSERS_BY_FORMAT)})")
        path = source.get("path") or os.path.join(raw_dir, f"{name}.raw")
        if not os.path.exists(path):
            stats[name] = {"status": "missing", "parsed": 0, "new_unique": 0}
            continue
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        parsed = 0
        new = 0
        try:
            proxies = list(PARSERS_BY_FORMAT[fmt](text))
        except Exception as exc:
            stats[name] = {"status": f"parse error: {exc}", "parsed": 0, "new_unique": 0}
            continue
        for proxy in proxies:
            parsed += 1
            key = dedup_key(proxy)
            if key not in seen:
                seen[key] = {"proxy": proxy, "source": name}
                new += 1
        stats[name] = {"status": "ok", "parsed": parsed, "new_unique": new}

    used_names = {}
    candidates = []
    for item in seen.values():
        proxy = item["proxy"]
        base = proxy["name"]
        count = used_names.get(base, 0)
        if count:
            proxy["name"] = f"{base}#{count + 1}"
        used_names[base] = count + 1
        candidates.append({
            "proxy": proxy,
            "source": item["source"],
            "testable": proxy["type"] in TCP_TYPES,
        })
    candidates.sort(key=lambda c: (c["source"], c["proxy"]["type"], c["proxy"]["server"]))
    return candidates, stats


def write_test_chunks(candidates, out_dir, chunk_size=1200,
                      mixed_port=17890, controller="127.0.0.1:19090"):
    """Split testable candidates into mihomo configs for delay testing."""
    os.makedirs(out_dir, exist_ok=True)
    testable = [c for c in candidates if c["testable"]]
    written = []
    for index in range(0, len(testable), chunk_size):
        chunk = testable[index:index + chunk_size]
        name = f"chunk-{index // chunk_size + 1:02d}"
        proxies = [c["proxy"] for c in chunk]
        config = {
            "mixed-port": mixed_port,
            "external-controller": controller,
            "log-level": "warning",
            "geodata-mode": False,
            "geo-auto-update": False,
            "proxies": proxies,
            "proxy-groups": [{
                "name": "PROXY",
                "type": "select",
                "proxies": [p["name"] for p in proxies],
            }],
            "rules": ["MATCH,PROXY"],
        }
        path = os.path.join(out_dir, f"{name}.yaml")
        with open(path, "w", encoding="utf-8") as f:
            dump_yaml(config, f)
        meta = [{"name": c["proxy"]["name"], "type": c["proxy"]["type"],
                 "source": c["source"]} for c in chunk]
        with open(os.path.join(out_dir, f"{name}.meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)
        written.append({"name": name, "nodes": len(chunk), "path": path})
    return written


def load_jsonl(path):
    if not path or not os.path.exists(path):
        return []
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def select_alive(candidates, delay_rows, status_rows=(), caps=None,
                 max_delay_ms=DEFAULT_MAX_DELAY_MS):
    """Pick the fastest verified nodes, capped per protocol type.

    delay_rows: {"name", "type", "delay"} from mihomo /delay tests.
    status_rows: {"name", "status"} from real HTTP checks; anything
    that did not return 204 is excluded, across all rounds supplied.
    """
    caps = dict(DEFAULT_CAPS if caps is None else caps)
    by_name = {c["proxy"]["name"]: c for c in candidates}
    bad_status = {r["name"]: r.get("status") for r in status_rows
                  if r.get("status") != 204}

    best = {}
    for row in delay_rows:
        name = row["name"]
        if name not in best or ("delay" in row and "delay" not in best[name]):
            best[name] = row
    alive = [r for r in best.values()
             if "delay" in r and r["delay"] <= max_delay_ms
             and r["name"] not in bad_status]
    alive.sort(key=lambda r: r["delay"])

    picked = []
    taken = Counter()
    missing = []
    for row in alive:
        node_type = row.get("type") or by_name.get(row["name"], {}).get("proxy", {}).get("type")
        if taken[node_type] >= caps.get(node_type, 0):
            continue
        candidate = by_name.get(row["name"])
        if candidate is None:
            missing.append(row["name"])
            continue
        proxy = dict(candidate["proxy"])
        proxy["_delay_ms"] = row["delay"]
        proxy["_source"] = candidate["source"]
        picked.append(proxy)
        taken[node_type] += 1
    picked.sort(key=lambda p: p["_delay_ms"])
    return picked, {"alive": len(alive), "excluded_bad_status": len(bad_status),
                    "missing": missing}


def build_config(picked, header_lines=()):
    """Build the publishable Clash config dict plus a comment header."""
    proxies = [{k: v for k, v in p.items() if not k.startswith("_")} for p in picked]
    names = [p["name"] for p in proxies]
    config = {
        "port": 7890,
        "socks-port": 7891,
        "allow-lan": True,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": [
            {"name": SELECT_GROUP, "type": "select",
             "proxies": [AUTO_GROUP] + names},
            {"name": AUTO_GROUP, "type": "url-test", "url": TEST_URL,
             "interval": 300, "proxies": names},
        ],
        "rules": ["GEOIP,CN,DIRECT,no-resolve", f"MATCH,{SELECT_GROUP}"],
    }
    header = "".join(f"# {line}\n" for line in header_lines)
    return header, config


def write_subscription(picked, out_path, header_lines=()):
    """Write the subscription file. Refuses to overwrite with zero nodes."""
    if not picked:
        raise ValueError("no alive nodes selected; refusing to overwrite "
                         f"{out_path} (previous subscription kept)")
    header, config = build_config(picked, header_lines)
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(header)
        dump_yaml(config, f)
    os.replace(tmp_path, out_path)
    return out_path
