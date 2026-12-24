#!/usr/bin/env python3
"""Times sandbox seed creates step by step, on a disposable host (it creates and destroys).

The daemon must log `briqyardd::profile=debug` (BRIQYARD_LOG) and list the image, size and
volume in `templates.sandbox_recipes`. Run it on the daemon's host, as a user that reads its journal:

  BRIQYARD_TOKEN=... create.py --image IMAGE@sha256:... --vcpus 1 --memory 512 --volume 2 \\
      --count 100 --concurrency 1

Each create is timed from the request to its first command's answer. The table gives, for each
stage, the time it took inside one create (summed when it ran several times), and where it
started. Stages nest (`device_wait` holds `udev_settle`), so rows do not add up. Everything it
makes is in a namespace of its own, destroyed at the end.
"""
import argparse, concurrent.futures, datetime, json, os, signal, subprocess, sys, threading, time
import urllib.request, uuid


class Daemon:
    def __init__(self, url, token):
        self.url, self.token = url, token

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.url + path, method=method,
                                     data=None if body is None else json.dumps(body).encode())
        req.add_header("authorization", "Bearer " + self.token)
        req.add_header("content-type", "application/json")
        with urllib.request.urlopen(req, timeout=300) as r:
            data = r.read()
        return json.loads(data) if data else None


def percentile(values, p):
    ordered = sorted(values)
    return ordered[max(0, -(-len(ordered) * p // 100) - 1)]


def events(lines):
    """(finished, stage, machine, seconds) of every profile line."""
    for line in lines:
        try:
            event = json.loads(line)
            fields = event["fields"]
            if fields["profile"] != "lifecycle":
                continue
            at = datetime.datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
            yield at.timestamp(), fields["stage"], fields["machine"], fields["elapsed_us"] / 1e6
        except (ValueError, KeyError, TypeError):
            continue


def attribute(ops, found):
    """Each event to the create of the machine it names, up to that create's end."""
    by_machine = {op["machine"]: op for op in ops}
    for finished, stage, machine, seconds in found:
        op = by_machine.get(machine)
        if op is None or finished > op["end"] + 0.001:
            continue
        total = op["stages"].setdefault(stage, [0.0, 0, finished - seconds - op["start"]])
        total[0] += seconds
        total[1] += 1
        total[2] = min(total[2], finished - seconds - op["start"])


def table(ops):
    names = {name for op in ops for name in op["stages"]}
    rows = []
    for name in names:
        seen = [op["stages"][name] for op in ops if name in op["stages"]]
        ms = [s[0] * 1000 for s in seen]
        rows.append((percentile([s[2] * 1000 for s in seen], 50), name, len(seen),
                     sum(s[1] for s in seen) / len(seen), percentile(ms, 50), percentile(ms, 95)))
    out = [f"{'stage':<22}{'at':>8}{'creates':>9}{'calls':>7}{'p50':>9}{'p95':>9}"]
    for at, name, creates, calls, p50, p95 in sorted(rows):
        out.append(f"{name:<22}{at:>8.1f}{creates:>9}{calls:>7.1f}{p50:>9.1f}{p95:>9.1f}")
    total = [(op["end"] - op["start"]) * 1000 for op in ops]
    out.append(f"{'TOTAL (first command)':<22}{'':>8}{len(ops):>9}{'':>7}"
               f"{percentile(total, 50):>9.1f}{percentile(total, 95):>9.1f}")
    return "\n".join(out)


def destroy_namespace(d, namespace):
    """Every machine listed in the run's own namespace, the seed last, then the namespace.
    One that will not go does not keep the others."""
    def attempt(method, path):
        try:
            return d.call(method, path)
        except OSError as error:
            print(f"cleanup {method} {path}: {error}", file=sys.stderr)

    listed = attempt("GET", f"/v1/machines?namespace={namespace}") or []
    for m in sorted(listed, key=lambda m: m["name"] == "seed"):
        attempt("DELETE", f"/v1/machines/{m['id']}")
    attempt("DELETE", f"/v1/namespaces/{namespace}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="http://127.0.0.1:7420")
    p.add_argument("--image", required=True)
    p.add_argument("--vcpus", type=int, default=1)
    p.add_argument("--memory", type=int, default=512, help="MiB")
    p.add_argument("--volume", type=int, default=0, help="GiB of the /work volume; 0: none")
    p.add_argument("--count", type=int, default=100)
    p.add_argument("--concurrency", type=int, default=1)
    p.add_argument("--warmup", type=int, default=2, help="rounds run and dropped")
    p.add_argument("--journal", default="journalctl -u briqyardd -o cat --no-pager")
    p.add_argument("--raw", help="write one JSON line per create here")
    a = p.parse_args()
    d = Daemon(a.url, os.environ["BRIQYARD_TOKEN"])
    shape = {"image": a.image, "size": {"vcpus": a.vcpus, "memory_mb": a.memory}}
    if a.volume:
        shape["volume"] = {"size_gb": a.volume, "mount": "/work"}
    # 128 random bits: what is in it is this run's, so all of it is destroyed.
    namespace = "profile-" + uuid.uuid4().hex

    def wait(machine):
        d.call("POST", f"/v1/machines/{machine}/wait?for=running&timeout=180")

    signal.signal(signal.SIGTERM, lambda *_: sys.exit("terminated"))
    try:
        builder = d.call("POST", "/v1/machines", dict(shape, namespace=namespace, name="seed",
                                                        template_build="sandbox-ready-v1", start=True))["id"]
        wait(builder)
        seed = d.call("POST", f"/v1/machines/{builder}/snapshots",
                      {"name": "profile", "memory": True, "template": True})

        def create(i, gate):
            body = dict(shape, namespace=namespace, name=f"c{i}", cmd=["sleep", "infinity"], start=True,
                        sandbox_seed={"machine_id": builder, "snapshot": seed["id"],
                                      "generation": seed["clone_generation"], "request_id": uuid.uuid4().hex})
            gate.wait()
            start = time.time()
            machine = d.call("POST", "/v1/machines", body)["id"]
            wait(machine)
            result = d.call("POST", f"/v1/machines/{machine}/exec", {"cmd": ["true"]})
            end = time.time()
            if result.get("exit_code") != 0:
                raise RuntimeError(f"first command of {machine}: exit {result.get('exit_code')}")
            return {"machine": machine, "start": start, "end": end, "stages": {}}

        ops, rounds = [], []
        n = a.concurrency
        with concurrent.futures.ThreadPoolExecutor(n) as pool:
            for r in range(a.warmup + -(-a.count // n)):
                since = time.time()
                # A run cut while a round is being submitted leaves workers short of peers.
                gate = threading.Barrier(n, timeout=30)
                batch = [f.result() for f in [pool.submit(create, r * n + i, gate) for i in range(n)]]
                time.sleep(0.2)
                journal = subprocess.run(a.journal.split() + ["--since", f"@{since - 1:.0f}"],
                                         capture_output=True, text=True, check=True).stdout
                attribute(batch, events(journal.splitlines()))
                for op in batch:
                    d.call("DELETE", f"/v1/machines/{op['machine']}")
                if r >= a.warmup:
                    ops += batch
                    rounds.append((max(o["end"] for o in batch) - min(o["start"] for o in batch)) * 1000)
    finally:
        destroy_namespace(d, namespace)
    if a.raw:
        with open(a.raw, "a") as f:
            for op in ops:
                f.write(json.dumps(op) + "\n")
    print(f"{a.vcpus} vCPU {a.memory} MiB, volume {a.volume} GiB, {len(ops)} creates, {n} at once; "
          f"all of a round ready p50 {percentile(rounds, 50):.1f} ms")
    print(table(ops))


if __name__ == "__main__":
    main()
