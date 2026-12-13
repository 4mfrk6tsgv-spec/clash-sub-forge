# clash-sub-forge

**Aggregate many subscription sources into one small, verified Clash/mihomo subscription.**
**把多个订阅源聚合成一份精简、实测存活的 Clash/mihomo 订阅。**

Free and shared node sources rot fast: thousands of entries, most of them dead, formats all different. clash-sub-forge is the pipeline that fixes that — fetch, parse, deduplicate, measure, verify, and publish only the fastest nodes that actually work. It has run daily for over a month, publishing ~70 verified nodes a day from ~9,000 raw entries.

免费/共享节点源烂得很快：几千条里绝大多数是死的，格式还各不相同。clash-sub-forge 就是治这个的流水线——拉源、解析、去重、测活、验证，只发布真正能用的最快节点。它已连续每日运行一个多月，每天从约 9000 条原始节点里挑出约 70 个实测存活节点发布。

## Why not just merge the subscriptions?

Three failure modes this tool is built around, all learned the hard way:

1. **One garbage node kills the whole file.** A VLESS REALITY node with an invalid public key (they exist in the wild) makes mihomo refuse the entire config. clash-sub-forge validates REALITY keys and short-ids at parse time and drops bad nodes before they can poison the output.
2. **Delay tests lie.** mihomo's `/delay` endpoint accepts any HTTP response — a broken node answering 400 still looks alive, and auto-select will keep choosing it. The `verify` step checks for a real HTTP 204 through each node, and the build step permanently excludes known-bad nodes across rounds so they cannot creep back in as replacements.
3. **YAML eats your credentials.** A REALITY short-id of `"08"` or a password of `"0123"` written as a bare YAML scalar comes back as `8` / `123` in Go YAML. Risky strings are force-quoted on output.
4. **Empty is worse than stale.** If a run finds zero alive nodes, the previous subscription is left untouched. Yesterday's working file beats today's empty one.
5. **Measure from a clean network.** Testing liveness from behind a transparent proxy produces false positives (everything looks open). Run the mihomo checks on a host with direct egress.

## Pipeline

```
fetch ──► parse ──► chunks ──► (mihomo delay tests) ──► build ──► verify
download   unify +    test        on a clean-egress     fastest    real HTTP
sources    dedup      configs     host                  per type   204 check
```

Supported inputs: Clash YAML, base64 URI lists, plain URI lines.
Supported protocols: Shadowsocks, VMess, VLESS (incl. REALITY), Trojan, Hysteria2, TUIC.
Private/loopback hosts are filtered out during parsing.

## Quick start

```bash
pip install .
cp examples/sources.example.yaml sources.yaml   # edit: your sources
clash-sub-forge fetch  --config sources.yaml --raw-dir data/raw
clash-sub-forge parse  --config sources.yaml --raw-dir data/raw --out data/candidates.json
clash-sub-forge chunks --candidates data/candidates.json --out-dir data/chunks
# Run mihomo with each chunk config on a clean-egress host and record
# delay results as data/results.jsonl: {"name", "type", "delay"} per line.
clash-sub-forge build  --candidates data/candidates.json \
                       --results data/results.jsonl \
                       --status data/status.jsonl \
                       --status data/status_cumulative.jsonl \
                       --out clash.yaml --picked-out data/picked.json
clash-sub-forge verify --config clash.yaml --picked data/picked.json \
                       --mihomo /usr/local/bin/mihomo --out data/status.jsonl
```

Source URLs may contain `{date}` / `{date_compact}` placeholders for
sources that publish one file per day. Per-protocol caps default to
trojan 25 / vmess 20 / ss 15 / vless 15 / hysteria2 5 (override with
`--caps`), and the delay ceiling defaults to 2000 ms (`--max-delay`).

Schedule the pipeline daily (cron, systemd timer, or your AI assistant)
and serve `clash.yaml` from any static host; clients then update
automatically from one subscription URL.

## Safety notes

- Only aggregate sources you have the right to use.
- Treat free/shared nodes as untrusted: fine for general browsing,
  **never for logging into accounts** — use your own stable egress for that.
- `sources.yaml`, raw downloads, and generated subscriptions contain
  node credentials; they are gitignored by default. Do not commit them.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
