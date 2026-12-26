#!/usr/bin/env python3
import hashlib
import http.client
import json
import os
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit


def request(peer, method, path, body=None, headers=None, timeout=160):
    url = urlsplit(peer["url"])
    if url.scheme == "https":
        conn = http.client.HTTPSConnection(
            url.hostname, url.port, timeout=timeout, context=ssl._create_unverified_context()
        )
        conn.connect()
        if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != peer["pin"]:
            conn.close()
            raise ValueError("wrong daemon certificate")
    else:
        if url.hostname != "127.0.0.1":
            raise ValueError("only the local fleet may use HTTP")
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)
    try:
        conn.request(
            method,
            path,
            None if body is None else json.dumps(body).encode(),
            {
                "Authorization": "Bearer " + peer["token"],
                "Content-Type": "application/json",
                **(headers or {}),
            },
        )
        response = conn.getresponse()
        data = response.read(2 << 20)
        result = json.loads(data) if data else {}
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), result
    finally:
        conn.close()


def ok(peer, method, path, body=None, *, timeout=160):
    status, _, result = request(peer, method, path, body, timeout=timeout)
    if not 200 <= status < 300:
        raise ValueError(f"{method} {path}: status {status} code {result.get('code', '-')}")
    return result


def wait_for_machine(peer, mid):
    response = ok(peer, "POST", f"/v1/machines/{mid}/wait?timeout=210", timeout=240)
    if response["state"] != "running":
        raise ValueError(f"fixture machine did not run: {response['state']}")
    return response


def shell(peer, mid, cmd):
    result = ok(
        peer,
        "POST",
        f"/v1/machines/{mid}/exec",
        {"cmd": ["sh", "-ec", cmd], "timeout_ms": 15000, "wake": False},
    )
    assert result["exit_code"] == 0, "guest command failed"
    return result["stdout"].strip()


def http_run(peer, host):
    u = urlsplit(peer["http"])
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
    try:
        conn.request("GET", "/run", headers={"Host": host})
        response = conn.getresponse()
        return response.status, response.read(4096).decode().strip()
    finally:
        conn.close()


def prepare(config):
    fleet, home, target = (config[key] for key in ("fleet", "home", "target"))
    image = config.get("image", "python:3.12-alpine")
    key = config["fixture"]
    idle = config.get("idle", False)
    machine = ok(
        fleet,
        "POST",
        "/v1/machines",
        {
            "namespace": f"{key}-move",
            "name": "mover",
            "region": "fixture",
            "image": image,
            "cmd": [
                "sh",
                "-ec",
                "mkdir -p /www; python -c 'import secrets; print(secrets.token_hex(16))' > /www/run; "
                "exec python -m http.server 8080 --directory /www",
            ],
            "restart": {"policy": "no"},
            "probes": {"readiness": {"http": {"port": 8080, "path": "/run"}, "period_sec": 1}},
            "size": {"memory_mb": 192, "vcpus": 1, "cpu_millis": 600},
            "volume": {"size_gb": 1, "mount": "/data"},
            "ports": [8080],
            "sleep": "20s" if idle else "never",
        },
    )
    mid = machine["id"]
    path = f"/v1/machines/{mid}"
    before = wait_for_machine(home, mid)
    assert request(target, "GET", path)[0] == 404
    old_run = shell(
        home, mid, "echo root-mark >/root/mark; echo data-mark >/data/mark; sync; cat /www/run"
    )
    assert len(old_run) == 32, "initial process marker is missing"
    endpoint = ok(
        fleet,
        "POST",
        path + "/endpoints",
        {"port": 8080, "protocol": "http", "host": key},
    )
    assert http_run(home, endpoint["host"]) == (200, old_run)
    if idle:
        deadline = time.monotonic() + 75
        while True:
            stop = ok(home, "GET", path)
            if stop["state"] == "stopped":
                break
            assert time.monotonic() < deadline, "idle fixture did not sleep"
            time.sleep(0.5)
        assert stop["stopped_reason"] == "idle" and stop["suspended"], stop["stopped_reason"]
        print("source suspended by its idle timer", flush=True)
    else:
        stop = ok(fleet, "POST", path + "/stop", {"suspend": False})
        assert stop["state"] == "stopped" and not stop["suspended"]
    control = ok(
        home,
        "POST",
        "/v1/machines",
        {
            "namespace": f"{key}-control",
            "name": "control",
            "image": image,
            "cmd": ["sleep", "3600"],
            "size": {"memory_mb": 192, "vcpus": 1, "cpu_millis": 600},
        },
    )
    wait_for_machine(home, control["id"])
    assert shell(home, control["id"], "echo control") == "control"
    status, _, refusal = request(home, "POST", path + "/start", headers={"If-Match": str(stop["version"])})
    assert status == 503 and refusal["code"] == "capacity", "home did not refuse real local admission"
    print("W0: direct home compute refused; unrelated guest still serving", flush=True)
    headers = {
        "If-Match": str(ok(home, "GET", path)["version"]),
        "x-briqyard-relocate-claim": f"claim_{key}",
    }
    return {
        "mid": mid,
        "namespace": machine["namespace"],
        "hostname": before["hostname"],
        "started_at": before["started_at"],
        "control": control["id"],
        "endpoint": {k: endpoint[k] for k in ("id", "host", "address")},
        "old_run": old_run,
        "headers": headers,
    }


def settle(config, case):
    fleet, home, target = (config[key] for key in ("fleet", "home", "target"))
    key = config["fixture"]
    assert case["namespace"] == f"{key}-move"
    assert case["headers"]["x-briqyard-relocate-claim"] == f"claim_{key}"
    mid, endpoint, old_run, headers = (case[k] for k in ("mid", "endpoint", "old_run", "headers"))
    path = f"/v1/machines/{mid}"
    since = time.monotonic()
    status, outcome, after = request(fleet, "POST", path + "/start", headers=headers, timeout=1200)
    print(f"writer response: status {status}, code {after.get('code', '-')}, {time.monotonic()-since:.3f}s", flush=True)
    assert status == 200 and outcome.get("x-briqyard-start-outcome") == "relocated_cold_boot"
    assert outcome.get("x-briqyard-previous-host") == "h_home"
    assert outcome.get("x-briqyard-host") == "h_target"
    assert after["id"] == mid and after["namespace"] == case["namespace"]
    assert after["hostname"] == case["hostname"] and after["started_at"] != case["started_at"]
    if "expected_started_at" in case:
        assert after["started_at"] == case["expected_started_at"]
    assert not after["suspended"]
    assert request(home, "GET", path)[0] in (404, 503)
    status, _, _ = request(home, "POST", path + "/start")
    assert status in (404, 503), "old source could start"
    wait_for_machine(target, mid)
    marks, new_run = shell(target, mid, "cat /root/mark /data/mark /www/run").rsplit("\n", 1)
    exec_at = time.monotonic() - since
    assert marks == "root-mark\ndata-mark" and old_run != new_run
    if "expected_run" in case:
        assert new_run == case["expected_run"]
    assert shell(home, case["control"], "echo control") == "control"
    ep_status, ep_headers, endpoint_after = request(fleet, "GET", f"/v1/endpoints/{endpoint['id']}")
    assert ep_status == 200 and ep_headers.get("x-briqyard-host") == "h_target"
    assert endpoint_after["host"] == endpoint["host"] and endpoint_after["id"] == endpoint["id"]
    assert endpoint_after["address"] == endpoint["address"]
    assert http_run(target, endpoint_after["host"]) == (200, new_run)
    http_at = time.monotonic() - since
    assert http_run(home, endpoint_after["host"])[0] != 200
    again_status, again_headers, again = request(fleet, "POST", path + "/start", headers=headers)
    assert again_status == 200 and again_headers["x-briqyard-start-outcome"] == "relocated_cold_boot"
    assert again["started_at"] == after["started_at"]
    assert shell(target, mid, "cat /www/run") == new_run
    print("same ID, private hostname and public endpoint; both disk markers; distinct process; same-claim replay", flush=True)
    print(f"first verified exec reply at {exec_at:.3f}s, first verified HTTP reply at {http_at:.3f}s", flush=True)


if __name__ == "__main__":
    config_path = Path(sys.argv[1])
    config = json.loads(config_path.read_text())
    case_path = config_path.with_name(f"{config['fixture']}.case.json")
    if sys.argv[2:] == ["--settle"]:
        case = json.loads(case_path.read_text())
    else:
        assert not sys.argv[2:]
        assert not case_path.exists(), "use --settle for the same claim"
        case = prepare(config)
        with case_path.open("x") as evidence:
            json.dump(case, evidence)
            evidence.flush()
            os.fsync(evidence.fileno())
    settle(config, case)
