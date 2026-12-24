"""The disposable daemon under test: restarts, and sandbox seeds with their clones."""

import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.request

import yaml

from resuspend import CONFIG, machine, run


TOKEN = "resuspend-ci"
API = "http://127.0.0.1:7420/v1"
NAMESPACE = "resuspend-ci"
SEED_IMAGE = "docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f"
SEED_CONFIG = "sha256:706db57fb2063f39f69632c5b5c9c439633fda35110e65587c5d85553fd1cc38"


def daemon_pid():
    return int(run("systemctl", "show", "-P", "MainPID", "briqyardd").strip())


def service_ready(old_pid):
    deadline = time.monotonic() + 220
    while time.monotonic() < deadline:
        try:
            if daemon_pid() not in (0, old_pid):
                run("briqyard", "status", timeout=3)
                return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        time.sleep(0.1)
    raise RuntimeError("replacement daemon did not become ready")


def restart(config):
    prior = daemon_pid()
    CONFIG.write_bytes(config)
    run("systemctl", "restart", "briqyardd")
    service_ready(prior)


def rendered(cfg):
    text = yaml.safe_dump(cfg, sort_keys=False)
    return text.replace("  host_ports:\n  - 9443\n", "  host_ports: [9443]\n").encode()


def size(mib):
    return {"vcpus": 2, "memory_mb": mib}


def seed_config(base, sizes):
    """Seeds need an authenticated API and one reviewed recipe per shape."""
    init = hashlib.sha256(Path(base["init"]).read_bytes()).hexdigest()
    os.environ["BRIQYARD_TOKEN"] = TOKEN
    return dict(base, token=TOKEN, templates={
        "enabled": True, "init_ready_init_sha256": init, "sandbox_recipes": [
            {"image": SEED_IMAGE, "image_config_digest": SEED_CONFIG, "init_sha256": init,
             "size": size(mib), "volume_gb": 0} for mib in sizes]})


def api(method, path, body=None):
    request = urllib.request.Request(
        API + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            data = response.read()
    except urllib.error.HTTPError as error:
        # The daemon's own words: which admission or check refused the call.
        raise RuntimeError(f"{method} {path.split('/')[1]}: {error.code} {error.read(200).decode(errors='replace')}") from None
    return json.loads(data) if data else None


def running(machine_id):
    api("POST", f"/machines/{machine_id}/wait?for=running&timeout=120")


class Seed:
    def __init__(self, mib):
        self.body = {"namespace": NAMESPACE, "image": SEED_IMAGE, "size": size(mib), "sleep": "never",
                     "start": True}
        self.builder = api("POST", "/machines", dict(
            self.body, name=f"seed-{mib}", egress={"mode": "none"}, template_build="sandbox-ready-v1"))["id"]

    def seal(self):
        running(self.builder)
        sealed = api("POST", f"/machines/{self.builder}/snapshots", {"memory": True, "template": True})
        self.snapshot, self.generation = sealed["id"], sealed["clone_generation"]
        # Its clones restore from the published artifact: the builder's memory is free for them.
        try:
            machine("stop", self.builder)
        except subprocess.CalledProcessError as error:
            print(f"seed builder kept running: {error.stderr[-200:]}", file=sys.stderr)

    def clone(self, name):
        machine_id = api("POST", "/machines", dict(
            self.body, name=name, cmd=["/bin/sh", "-ec", "sleep infinity"],
            sandbox_seed={"machine_id": self.builder, "snapshot": self.snapshot,
                          "generation": self.generation, "request_id": name}))["id"]
        running(machine_id)
        return machine_id

    def artifacts(self, jail_base):
        """Content and identity of the memory every clone of this seed restores from."""
        directory = jail_base / "memory-artifacts" / self.builder / self.snapshot
        found = {}
        for kind in ("state", "mem"):
            path = directory / f"{self.generation}.{kind}"
            with path.open("rb") as file:
                digest = hashlib.file_digest(file, "sha256").hexdigest()
            attrs = path.stat()
            found[kind] = (digest, attrs.st_ino, attrs.st_mtime_ns, attrs.st_size, attrs.st_mode)
        return found


@contextlib.contextmanager
def seeded(mib):
    """A sealed seed. Every clone made from it must be removed before the block ends."""
    seed = Seed(mib)
    try:
        seed.seal()
        yield seed
    finally:
        machine("rm", seed.builder)
