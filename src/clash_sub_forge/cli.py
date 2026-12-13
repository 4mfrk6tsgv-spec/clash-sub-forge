"""Command line interface.

Typical daily run:

    clash-sub-forge fetch  --config sources.yaml --raw-dir data/raw
    clash-sub-forge parse  --config sources.yaml --raw-dir data/raw \
                           --out data/candidates.json
    clash-sub-forge chunks --candidates data/candidates.json \
                           --out-dir data/chunks
    # ... run mihomo delay tests on a clean-egress host, producing
    #     data/results.jsonl with {"name", "type", "delay"} rows ...
    clash-sub-forge build  --candidates data/candidates.json \
                           --results data/results.jsonl \
                           --status data/status.jsonl \
                           --status data/status_cumulative.jsonl \
                           --out clash.yaml --picked-out data/picked.json
    clash-sub-forge verify --config clash.yaml \
                           --picked data/picked.json \
                           --mihomo /usr/local/bin/mihomo \
                           --out data/status.jsonl
"""
import argparse
import datetime
import json
import os
import sys
from collections import Counter

import yaml

from . import __version__
from .pipeline import (DEFAULT_CAPS, DEFAULT_MAX_DELAY_MS, fetch_sources,
                       load_jsonl, parse_sources, select_alive,
                       write_subscription, write_test_chunks)
from .verify import verify_nodes


def load_config(path):
    with open(path, encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    sources = config.get("sources") or []
    if not sources:
        raise SystemExit(f"{path}: no sources configured")
    for source in sources:
        if not source.get("name") or not (source.get("url") or source.get("path")):
            raise SystemExit(f"{path}: every source needs a name and a url or path")
    return config


def parse_caps(text):
    if not text:
        return None
    caps = dict(DEFAULT_CAPS)
    for part in text.split(","):
        key, _, value = part.partition("=")
        caps[key.strip()] = int(value)
    return caps


def cmd_fetch(args):
    config = load_config(args.config)
    for result in fetch_sources(config["sources"], args.raw_dir):
        print(result["name"], result["status"],
              result.get("bytes", ""), result.get("error", ""))
    return 0


def cmd_parse(args):
    config = load_config(args.config)
    candidates, stats = parse_sources(config["sources"], args.raw_dir)
    for name, stat in stats.items():
        print(f"{name}: {stat['status']} parsed={stat['parsed']} "
              f"new_unique={stat['new_unique']}")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(candidates, f, ensure_ascii=False, indent=1)
    print("TOTAL unique:", len(candidates))
    print("by type:", dict(Counter(c["proxy"]["type"] for c in candidates)))
    print("testable:", sum(1 for c in candidates if c["testable"]),
          "unverifiable(UDP):", sum(1 for c in candidates if not c["testable"]))
    print("wrote", args.out)
    return 0


def cmd_chunks(args):
    with open(args.candidates, encoding="utf-8") as f:
        candidates = json.load(f)
    for chunk in write_test_chunks(candidates, args.out_dir,
                                   chunk_size=args.chunk_size):
        print(chunk["name"], chunk["nodes"], "nodes ->", chunk["path"])
    return 0


def cmd_build(args):
    with open(args.candidates, encoding="utf-8") as f:
        candidates = json.load(f)
    delay_rows = load_jsonl(args.results)
    status_rows = []
    for path in args.status or []:
        status_rows.extend(load_jsonl(path))
    picked, info = select_alive(candidates, delay_rows, status_rows,
                                caps=parse_caps(args.caps),
                                max_delay_ms=args.max_delay)
    print(f"alive <= {args.max_delay}ms: {info['alive']} "
          f"(excluded {info['excluded_bad_status']} known-bad)")
    print("picked:", len(picked),
          dict(Counter(p["type"] for p in picked)),
          dict(Counter(p["_source"] for p in picked)))
    if info["missing"]:
        print("WARNING alive names not in candidates:", info["missing"])
    today = datetime.date.today().isoformat()
    header = [
        f"Aggregated subscription built by clash-sub-forge on {today}",
        f"{len(picked)} nodes verified alive (delay <= {args.max_delay}ms), "
        f"fastest per protocol from {info['alive']} qualifying nodes",
        "Nodes come from the sources configured by the operator; "
        "treat free nodes as untrusted and do not use them for account logins.",
    ]
    try:
        write_subscription(picked, args.out, header)
    except ValueError as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 1
    if args.picked_out:
        with open(args.picked_out, "w", encoding="utf-8") as f:
            json.dump(picked, f, ensure_ascii=False, indent=1)
    print("wrote", args.out, os.path.getsize(args.out), "bytes")
    return 0


def cmd_verify(args):
    results = verify_nodes(args.config, args.picked, args.mihomo, args.work_dir)
    with open(args.out, "w", encoding="utf-8") as f:
        for row in results:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    ok = sum(1 for r in results if r["status"] == 204)
    print(f"verified {ok}/{len(results)} nodes return HTTP 204")
    for row in results:
        if row["status"] != 204:
            print("BAD", row["name"], row["status"])
    print("wrote", args.out)
    return 0 if ok == len(results) else 2


def main(argv=None):
    parser = argparse.ArgumentParser(prog="clash-sub-forge")
    parser.add_argument("--version", action="version",
                        version=f"clash-sub-forge {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("fetch", help="download configured sources")
    p.add_argument("--config", required=True)
    p.add_argument("--raw-dir", default="data/raw")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("parse", help="parse and deduplicate sources")
    p.add_argument("--config", required=True)
    p.add_argument("--raw-dir", default="data/raw")
    p.add_argument("--out", default="data/candidates.json")
    p.set_defaults(func=cmd_parse)

    p = sub.add_parser("chunks", help="write mihomo delay-test configs")
    p.add_argument("--candidates", default="data/candidates.json")
    p.add_argument("--out-dir", default="data/chunks")
    p.add_argument("--chunk-size", type=int, default=1200)
    p.set_defaults(func=cmd_chunks)

    p = sub.add_parser("build", help="build the publishable subscription")
    p.add_argument("--candidates", default="data/candidates.json")
    p.add_argument("--results", default="data/results.jsonl")
    p.add_argument("--status", action="append",
                   help="HTTP status jsonl (repeatable; include the cumulative file)")
    p.add_argument("--caps", help="per-type caps, e.g. trojan=25,vmess=20,ss=15")
    p.add_argument("--max-delay", type=int, default=DEFAULT_MAX_DELAY_MS)
    p.add_argument("--out", default="clash.yaml")
    p.add_argument("--picked-out", default="data/picked.json")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("verify", help="verify picked nodes return HTTP 204")
    p.add_argument("--config", default="clash.yaml")
    p.add_argument("--picked", default="data/picked.json")
    p.add_argument("--mihomo", required=True, help="path to the mihomo binary")
    p.add_argument("--work-dir", default="data/verify-work")
    p.add_argument("--out", default="data/status.jsonl")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
