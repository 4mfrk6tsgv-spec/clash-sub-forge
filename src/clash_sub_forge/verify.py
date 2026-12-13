"""Verify picked nodes return a real HTTP 204 through mihomo.

A delay test alone is not proof: mihomo's /delay endpoint accepts any
HTTP response, including a 400 from a broken node, and the auto-select
group will then keep choosing that node. This module starts mihomo
with the built subscription, switches the selector group node by node
(PUT /proxies/<group>), and records the real status code of a
generate_204 request through the HTTP proxy port.
"""
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from .pipeline import SELECT_GROUP, TEST_URL


def _put_selector(controller, group, name):
    url = "http://%s/proxies/%s" % (controller, urllib.parse.quote(group, safe=""))
    data = json.dumps({"name": name}).encode()
    request = urllib.request.Request(
        url, data=data, method="PUT",
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status


def _fetch_status(proxy_url, test_url, timeout=10):
    command = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
               "-x", proxy_url, "--max-time", str(timeout), test_url]
    try:
        out = subprocess.run(command, capture_output=True, text=True,
                             timeout=timeout + 10)
        code = out.stdout.strip()
        return int(code) if code.isdigit() else 0
    except Exception:
        return 0


def verify_nodes(config_path, picked_path, mihomo_binary, work_dir,
                 controller="127.0.0.1:19090", proxy_url="http://127.0.0.1:7890",
                 group=SELECT_GROUP, test_url=TEST_URL):
    """Return [{"name": ..., "status": int}, ...] for every picked node."""
    # Published subscriptions carry no external-controller; append one
    # to a temporary copy so the selector can be switched. The
    # published file itself is never modified.
    with open(config_path, encoding="utf-8") as f:
        config_text = f.read()
    run_config = config_path
    if "external-controller" not in config_text:
        run_config = config_path + ".verify-tmp.yaml"
        with open(run_config, "w", encoding="utf-8") as f:
            f.write(config_text.rstrip("\n") +
                    f"\nexternal-controller: {controller}\n")

    with open(picked_path, encoding="utf-8") as f:
        picked = json.load(f)

    os.makedirs(work_dir, exist_ok=True)
    log_path = os.path.join(work_dir, "mihomo-verify.log")
    with open(log_path, "w") as log:
        proc = subprocess.Popen([mihomo_binary, "-d", work_dir, "-f", run_config],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            ready = False
            for _ in range(60):
                try:
                    with urllib.request.urlopen(
                            f"http://{controller}/version", timeout=3) as r:
                        if r.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(1)
            if not ready:
                raise RuntimeError(
                    f"mihomo did not start; see {log_path}")
            results = []
            for node in picked:
                name = node["name"]
                try:
                    _put_selector(controller, group, name)
                except Exception:
                    results.append({"name": name, "status": 0})
                    continue
                time.sleep(0.3)
                results.append({"name": name,
                                "status": _fetch_status(proxy_url, test_url)})
            return results
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
