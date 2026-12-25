import hashlib
import http.client
import ipaddress
import json
import os
import socket
import sys
from contextlib import ExitStack, closing
from pathlib import Path


PREFIX = "/internal/stopped-moves/v1"
PORTS = (32766, 32767)
CREATED = "2000-01-01T00:00:00Z"


def write(work, name, value):
    (work / name).write_text(json.dumps(value) + "\n", encoding="utf-8")


def read(work, name):
    return json.loads((work / name).read_text(encoding="utf-8"))


def prepare(work, tag, daemon):
    network = ipaddress.IPv4Network("10.64.0.0/10")
    used = {item["subnet"] for item in read(work, "namespaces.json")}
    index, subnet = next(
        (index, str(subnet))
        for index, subnet in enumerate(network.subnets(new_prefix=24))
        if str(subnet) not in used
    )
    ids = [f"ep_{tag}-{suffix}" for suffix in ("a", "b")]
    identity = {
        "operation": f"{tag}-private",
        "machine": f"m_{tag}-private",
        "namespace": f"{tag}-private",
        "stopped_version": 0,
        "source": "reader_remote",
        "target": "local",
        "endpoints": ids,
    }
    host = {"format": "v1", "identity": identity, "daemon": daemon, "phase": "target_aborted"}
    subnet_hold = {"index": index, "cidr": subnet, "created_at": CREATED}
    endpoints = [
        {"id": endpoint, "created_at": CREATED, "guest_port": 8080, "delivery": {"tcp": f"127.0.0.1:{port}"}}
        for endpoint, port in zip(ids, PORTS, strict=True)
    ]
    manifest = ("v1", identity, daemon, "aborted", subnet_hold, endpoints, [], None)
    digest = hashlib.sha256(json.dumps(manifest, separators=(",", ":")).encode()).hexdigest()
    subnet_claim = {
        "fleet": {"format": "v1", "identity": identity, "phase": "aborted"},
        "daemon": daemon,
        "reservations_sha256": digest,
    }
    tcp_claim = {**subnet_claim, "endpoints": ids}
    hold = {
        "format": "v1",
        "identity": identity,
        "daemon": daemon,
        "disposition": "aborted",
        "subnet": subnet_hold,
        "endpoints": endpoints,
        "never_reserved": [],
        "private_tcp_abort": tcp_claim,
        "private_subnet_abort": subnet_claim,
    }
    write(work, "private-host.json", host)
    write(work, "private-hold.json", hold)
    print(subnet)


def call(path, expected, value=None):
    data = None if value is None else json.dumps(value).encode()
    headers = {"Authorization": "Bearer " + os.environ["BRIQYARD_TOKEN"], "Content-Type": "application/json"}
    with closing(http.client.HTTPConnection("127.0.0.1", 7420, timeout=5)) as connection:
        connection.request("GET" if data is None else "POST", path, data, headers)
        with connection.getresponse() as response:
            status = response.status
            body = response.read(1 << 20)
    if status != expected:
        raise ValueError(f"{path}: wanted status {expected}, received {status}")
    return json.loads(body)


def listen(stack, port):
    listener = stack.enter_context(socket.socket())
    listener.bind(("127.0.0.1", port))
    listener.listen(1)


def inspect_receipts(host, hold, present):
    inventory = call(PREFIX + "/inventory", 200)
    (entry,) = (item for item in inventory["moves"] if item["host"]["identity"] == host["identity"])
    expected = {
        "disposition": "aborted",
        "reservations_sha256": hold["private_subnet_abort"]["reservations_sha256"],
        "subnet_reserved": True,
        "tcp_endpoints": host["identity"]["endpoints"],
        "http_endpoints": [],
        "never_reserved": [],
        "unreserved_abort": None,
        "private_tcp_abort": {"claim": hold["private_tcp_abort"], "host": host} if present else None,
        "private_subnet_abort": {"claim": hold["private_subnet_abort"], "host": host} if present else None,
    }
    if inventory["daemon"] != host["daemon"] or entry != {"host": host, "reservations": expected}:
        raise ValueError("wrong native private reservation inventory")


def confirm(work, replay):
    host = read(work, "private-host.json")
    hold = read(work, "private-hold.json")
    tcp = hold["private_tcp_abort"]
    subnet = hold["private_subnet_abort"]
    tcp_path = PREFIX + "/confirm-private-tcp-abort"
    subnet_path = PREFIX + "/confirm-private-subnet-abort"
    if not replay:
        inspect_receipts(host, hold, False)
        call(subnet_path, 503, subnet)
        with ExitStack() as stack:
            listen(stack, PORTS[1])
            call(tcp_path, 500, tcp)
            listen(stack, PORTS[0])
        inspect_receipts(host, hold, False)
    with ExitStack() as stack:
        if replay:
            for port in PORTS:
                listen(stack, port)
        if call(tcp_path, 200, tcp) != {"claim": tcp, "host": host}:
            raise ValueError("wrong native TCP receipt")
        if call(subnet_path, 200, subnet) != {"claim": subnet, "host": host}:
            raise ValueError("wrong native subnet receipt")
        inspect_receipts(host, hold, True)
        identity = host["identity"]
        fenced = [f"/v1/machines/{identity['machine']}", f"/v1/namespaces/{identity['namespace']}"]
        fenced.extend(f"/v1/endpoints/{endpoint}" for endpoint in identity["endpoints"])
        for path in fenced:
            if call(path, 503).get("code") != "move_unresolved":
                raise ValueError("private receipt did not preserve the old identity fence")


def main():
    if (
        os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.environ.get("BRIQYARD_NATIVE_STOPPED_MOVE_READER") != "native-ci-upgrade"
        or os.environ.get("BRIQYARD_TOKEN") != "upgrade-ci-token"
    ):
        raise SystemExit("private stopped-move receipts require the disposable authenticated upgrade fixture")
    mode, work, *args = sys.argv[1:]
    work = Path(work)
    if mode == "prepare":
        prepare(work, *args)
    elif mode in ("settle", "replay") and not args:
        confirm(work, replay=mode == "replay")
    else:
        raise SystemExit("unknown private stopped-move fixture step")


if __name__ == "__main__":
    main()
