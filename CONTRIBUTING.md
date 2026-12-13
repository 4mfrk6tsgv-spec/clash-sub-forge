# Contributing

Issues and pull requests are welcome.

- **Bugs:** include the command you ran, the source format involved, and
  a minimal synthetic example. Never paste real node credentials,
  subscription URLs with tokens, or your `sources.yaml`.
- **New protocol/format support:** add a parser in
  `src/clash_sub_forge/parsers.py` plus tests with synthetic fixtures.
- **Tests:** `PYTHONPATH=src python3 -m unittest discover -s tests -v`
  must pass. New behavior needs a test.
- Keep the safety rules intact: private-host filtering, REALITY key
  validation, risky-string YAML quoting, and never publishing an
  empty subscription.
