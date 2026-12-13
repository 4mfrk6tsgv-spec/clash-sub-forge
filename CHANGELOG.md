# Changelog

## v0.1.0 — 2026-12-14

First public release, extracted from a pipeline that has run daily for
over a month.

- `fetch`: download configured sources (Clash YAML / base64 list / URI
  lines), with `{date}` placeholders; failed downloads never overwrite
  the previous raw file.
- `parse`: unify formats, validate REALITY keys, filter private hosts,
  deduplicate by (type, server, port, credential).
- `chunks`: split testable candidates into mihomo delay-test configs.
- `build`: pick the fastest verified nodes per protocol, exclude
  known-bad nodes across rounds, force-quote YAML-risky strings, and
  refuse to overwrite the subscription when zero nodes are alive.
- `verify`: check every picked node returns a real HTTP 204 through
  mihomo, catching nodes that pass delay tests but answer 400.
