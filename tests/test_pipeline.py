import os
import tempfile
import unittest

import yaml

from clash_sub_forge.pipeline import (build_config, expand_date_placeholders,
                                      parse_sources, select_alive,
                                      write_subscription)
from clash_sub_forge.yamlutil import dump_yaml
import io


def candidate(name, node_type="trojan", server="example.com"):
    return {"proxy": {"name": name, "type": node_type, "server": server,
                      "port": 443, "password": "pw", "udp": True},
            "source": "test", "testable": True}


class TestSelectAlive(unittest.TestCase):
    def test_caps_and_delay_filter(self):
        candidates = [candidate(f"n{i}", server=f"h{i}.example.com")
                      for i in range(5)]
        rows = [{"name": f"n{i}", "type": "trojan", "delay": 100 + i}
                for i in range(5)]
        rows.append({"name": "n4", "type": "trojan", "delay": 9999})
        picked, info = select_alive(candidates, rows, caps={"trojan": 2})
        self.assertEqual([p["name"] for p in picked], ["n0", "n1"])

    def test_bad_status_excluded_across_rounds(self):
        candidates = [candidate("good"), candidate("bad", server="b.example.com")]
        rows = [{"name": "bad", "type": "trojan", "delay": 50},
                {"name": "good", "type": "trojan", "delay": 100}]
        status = [{"name": "bad", "status": 400},
                  {"name": "good", "status": 204}]
        picked, info = select_alive(candidates, rows, status)
        self.assertEqual([p["name"] for p in picked], ["good"])
        self.assertEqual(info["excluded_bad_status"], 1)


class TestBuild(unittest.TestCase):
    def test_zero_nodes_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clash.yaml")
            with open(path, "w") as f:
                f.write("previous subscription")
            with self.assertRaises(ValueError):
                write_subscription([], path)
            with open(path) as f:
                self.assertEqual(f.read(), "previous subscription")

    def test_risky_strings_stay_strings(self):
        picked = [{"name": "n", "type": "vless", "server": "example.com",
                   "port": 443, "uuid": "u", "udp": True,
                   "reality-opts": {"public-key": "k", "short-id": "08"},
                   "_delay_ms": 10, "_source": "test"}]
        header, config = build_config(picked)
        stream = io.StringIO()
        dump_yaml(config, stream)
        text = stream.getvalue()
        self.assertIn("short-id: '08'", text)
        loaded = yaml.safe_load(text)
        self.assertEqual(
            loaded["proxies"][0]["reality-opts"]["short-id"], "08")


class TestParseSources(unittest.TestCase):
    def test_dedup_across_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a", "b"):
                with open(os.path.join(tmp, f"{name}.raw"), "w") as f:
                    f.write("trojan://pw@example.com:443#same\n")
            sources = [{"name": "a", "format": "lines"},
                       {"name": "b", "format": "lines"}]
            candidates, stats = parse_sources(sources, tmp)
            self.assertEqual(len(candidates), 1)
            self.assertEqual(stats["b"]["new_unique"], 0)


class TestDatePlaceholders(unittest.TestCase):
    def test_expand(self):
        import datetime
        url = expand_date_placeholders(
            "https://example.com/{date}/{date_compact}.yaml",
            today=datetime.date(2026, 12, 14))
        self.assertEqual(url, "https://example.com/2026-12-14/20261214.yaml")


if __name__ == "__main__":
    unittest.main()
