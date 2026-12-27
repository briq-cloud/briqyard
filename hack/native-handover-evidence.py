#!/usr/bin/env python3
"""Private receipt checks for the disposable native handover qualification."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path


TICKET_ID = re.compile(r"[a-fA-F0-9]{32}\Z")
MAX_SAMPLE_GAP_NS = 4_000_000_000
MAX_DIAGNOSTIC_BYTES = 64 * 1024
DIAGNOSTICS = {
    b"capacity": "capacity",
    b"qualified execution clock unavailable": "clock_unavailable",
    b"not enough space": "disk_space",
    b"connection refused": "connection_refused",
    b"unauthorized": "unauthorized",
    b"permission denied": "permission_denied",
    b"boot failed": "boot_failed",
    b"no such file or directory": "file_missing",
    b"no failed exec probe was observed": "timing_no_refusal",
    b"measured exec refusal is outside": "timing_out_of_bounds",
    b"pending ticket state changed": "ticket_delta",
    b"pending ticket identity is invalid": "ticket_identity",
    b"probe namespace has": "probe_fence",
    b"probe machine or namespace has": "probe_receipt",
    b"invalid or incomplete bounded receipt": "receipt_invalid",
}


class EvidenceRefusal(ValueError):
    def __init__(self, message, **numbers):
        super().__init__(message)
        self.numbers = numbers


def summarize_diagnostics(data):
    raw = data[:MAX_DIAGNOSTIC_BYTES]
    text = raw.lower()
    summaries = []
    for line in raw.splitlines():
        prefix = b"native handover evidence: "
        if not line.startswith(prefix):
            continue
        try:
            item = json.loads(line[len(prefix):])
            if not isinstance(item, dict) or item.get("code") not in (
                    "ticket_delta", "timing_out_of_bounds", "daemon_drain_too_short"):
                continue
            known = {
                "ticket_delta": ("before", "after", "added", "removed"),
                "timing_out_of_bounds": ("lowerMs", "upperMs", "minimumMs", "maximumMs"),
                "daemon_drain_too_short": ("elapsedMs", "minimumMs"),
            }[item["code"]]
            if all(type(item.get(key)) in (int, float) and 0 <= item[key] <= 1_000_000 for key in known):
                summaries.append({"code": item["code"], **{key: item[key] for key in known}})
        except (ValueError, TypeError):
            continue
    return {"scannedBytes": len(raw), "truncated": len(data) > len(raw),
            "categories": [label for phrase, label in DIAGNOSTICS.items()
                           if phrase in text or b"native handover evidence: " + label.encode() in text],
            "observations": summaries[:8]}


def read_tickets(path):
    raw = Path(path).read_bytes()
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("ticket state exceeds its bound")
    record = json.loads(raw)
    if isinstance(record, list):
        if len(record) > 4096 or any(not isinstance(ticket_id, str)
                                     or not TICKET_ID.fullmatch(ticket_id) for ticket_id in record):
            raise ValueError("ticket identity snapshot is invalid")
        if len(set(record)) != len(record):
            raise ValueError("ticket identity snapshot is duplicated")
        return sorted(record)
    if not isinstance(record, dict):
        raise ValueError("ticket state is invalid")
    pending = record.get("pending")
    if not isinstance(pending, dict) or len(pending) > 4096:
        raise ValueError("pending ticket state is invalid")
    ids = sorted(pending)
    if any(not isinstance(ticket_id, str) or not TICKET_ID.fullmatch(ticket_id)
           or not isinstance(pending[ticket_id], dict)
           or pending[ticket_id].get("id") != ticket_id for ticket_id in ids):
        raise ValueError("pending ticket identity is invalid")
    return ids


def read_json_lines(path):
    text = Path(path).read_text()
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines.pop()
    return [json.loads(line) for line in lines]


def compare_tickets(before, after, expected_new, expected_removed):
    before_ids = read_tickets(before)
    after_ids = read_tickets(after)
    added = sorted(set(after_ids) - set(before_ids))
    removed = sorted(set(before_ids) - set(after_ids))
    if len(added) != expected_new or len(removed) != expected_removed:
        raise EvidenceRefusal("ticket_delta", before=len(before_ids), after=len(after_ids),
                              added=len(added), removed=len(removed))
    return {"before": before_ids, "after": after_ids, "added": added, "removed": removed}


def check_hop(samples_path, marks_path, host, hop, lower_ms, upper_ms):
    samples = read_json_lines(samples_path)
    marks = read_json_lines(marks_path)
    relevant = [mark for mark in marks if mark.get("host") == host and mark.get("hop") == hop]
    started = next((m["monotonicNs"] for m in relevant if m.get("event") == "start"), None)
    ended = next((m["monotonicNs"] for m in relevant if m.get("event") == "end"), None)
    if not isinstance(started, int) or not isinstance(ended, int) or ended <= started:
        raise ValueError("handover timing marks are incomplete")
    host_samples = sorted(
        (sample for sample in samples if sample.get("host") == host),
        key=lambda sample: sample.get("startedNs", -1),
    )
    first_failure_index = next(
        (index for index, sample in enumerate(host_samples)
         if sample.get("startedNs", 0) >= started and sample.get("ok") is False),
        None,
    )
    first_success_after = next(
        (index for index, sample in enumerate(host_samples)
         if sample["startedNs"] >= ended and sample["ok"] is True),
        None,
    )
    if first_success_after is None:
        raise ValueError("no successful exec following the handover")
    if first_failure_index is None or first_failure_index > first_success_after:
        if lower_ms:
            raise ValueError("no failed exec probe was observed during the handover")
        before_start = next(
            (index for index in range(first_success_after - 1, -1, -1)
             if host_samples[index]["endedNs"] <= started),
            None,
        )
        if before_start is None:
            raise ValueError("no completed exec probe before the handover")
        bracket = host_samples[before_start:first_success_after + 1]
        if any(sample["ok"] is not True for sample in bracket):
            raise ValueError("unsampled-refusal bracket contains a failed exec")
        if any(right["startedNs"] - left["startedNs"] > MAX_SAMPLE_GAP_NS
               for left, right in zip(bracket, bracket[1:])):
            raise ValueError("exec probes have a cadence gap around the refusal interval")
        outage_upper_ms = max(
            (right["endedNs"] - left["startedNs"]) / 1_000_000
            for left, right in zip(bracket, bracket[1:])
        )
        if outage_upper_ms >= upper_ms:
            raise EvidenceRefusal("timing_out_of_bounds", lowerMs=0.0,
                                  upperMs=round(outage_upper_ms, 3), minimumMs=lower_ms,
                                  maximumMs=upper_ms)
        return {
            "host": host, "hop": hop, "failedProbeCount": 0, "execOutageLowerBoundMs": 0.0,
            "execOutageUpperBoundMs": round(outage_upper_ms, 3),
        }
    if first_failure_index == 0:
        raise ValueError("no failed exec probe was observed during the handover")
    first_failure = host_samples[first_failure_index]
    if first_failure.get("startedNs", 0) > ended:
        raise ValueError("exec refusal began after the handover command completed")
    prior = host_samples[first_failure_index - 1]
    if prior.get("ok") is not True or prior.get("endedNs", 0) > first_failure["startedNs"]:
        raise ValueError("failed probe is not immediately preceded by a successful exec")
    failures = []
    index = first_failure_index
    while index < len(host_samples) and host_samples[index].get("ok") is False:
        failures.append(host_samples[index])
        index += 1
    if index == len(host_samples) or host_samples[index].get("ok") is not True:
        raise ValueError("failed exec interval has no successful closing probe")
    later = host_samples[index]
    for sample in host_samples[index:]:
        if sample["startedNs"] >= ended and sample["ok"] is True:
            break
        if sample["ok"] is False:
            raise ValueError("multiple exec refusal intervals during one handover")
    bracket = [prior, *failures, later]
    if any(right["startedNs"] - left["startedNs"] > MAX_SAMPLE_GAP_NS
           for left, right in zip(bracket, bracket[1:])):
        raise ValueError("exec probes have a cadence gap around the refusal interval")
    failure_lower_ms = max(
        0.0, (failures[-1]["startedNs"] - failures[0]["endedNs"]) / 1_000_000
    )
    outage_upper_ms = (later["endedNs"] - prior["startedNs"]) / 1_000_000
    if failure_lower_ms < lower_ms or outage_upper_ms >= upper_ms:
        raise EvidenceRefusal("timing_out_of_bounds", lowerMs=round(failure_lower_ms, 3),
                              upperMs=round(outage_upper_ms, 3), minimumMs=lower_ms, maximumMs=upper_ms)
    return {
        "host": host,
        "hop": hop,
        "failedProbeCount": len(failures),
        "execOutageLowerBoundMs": round(failure_lower_ms, 3),
        "execOutageUpperBoundMs": round(outage_upper_ms, 3),
    }


def check_drain(stream, before_path, after_path, expiry_ms, hop, fallback=False):
    fallback = fallback or hop == "first"
    before = json.loads(Path(before_path).read_bytes())
    after = json.loads(Path(after_path).read_bytes())
    if before["bootId"] != after["bootId"] or before["pid"] == after["pid"]:
        raise ValueError("handover drain identity did not change on the same boot")
    boot_id = before["bootId"].replace("-", "")
    events = {}
    for index, raw in enumerate(stream):
        if index >= 512 or len(raw) > 65536:
            raise ValueError("handover journal exceeded its bounds")
        row = json.loads(raw)
        if row.get("_BOOT_ID") != boot_id:
            continue
        identity = next((item for item in (before, after)
                         if str(item["pid"]) == row.get("_PID")), None)
        if identity is None:
            continue
        monotonic_us = int(row["__MONOTONIC_TIMESTAMP"])
        if monotonic_us * 1000 < identity["startMonotonicNs"]:
            continue
        try:
            fields = json.loads(row.get("MESSAGE", "")).get("fields", {})
        except (ValueError, AttributeError, TypeError):
            continue
        name = fields.get("message")
        allowed = ("handed over", "hand-over fence witness written",
                   "hand-over fence witness not written") if identity is before else (
            "briqyardd listening", "serving again", "hand-over fence witness accepted",
            "hand-over fence witness not used",
        )
        if name in allowed:
            if name in events:
                raise ValueError("duplicate daemon handover journal event")
            events[name] = (monotonic_us, int(row["__REALTIME_TIMESTAMP"]), fields)
    old_mono, old_wall, _ = events["handed over"]
    new_mono, new_wall, _ = events["briqyardd listening"]
    elapsed_ms = (new_mono - old_mono) / 1000
    if abs((new_wall - old_wall) - (new_mono - old_mono)) > 100_000:
        raise ValueError("journal clocks changed during daemon handover")
    remaining_ms = max(0.0, expiry_ms - old_wall / 1000)
    decision = "hand-over fence witness not used" if fallback else "hand-over fence witness accepted"
    decision_mono, _, fields = events[decision]
    if not old_mono <= decision_mono <= new_mono:
        raise ValueError("daemon handover journal events are out of order")
    carried_ms = 0 if fallback else fields.get("wait_ms")
    if type(carried_ms) is not int or not 0 <= carried_ms <= 80_000:
        raise ValueError("invalid daemon witness remainder")
    minimum_ms = max(remaining_ms, 80_000 if fallback else carried_ms)
    refused = events.get("hand-over fence witness not written")
    if elapsed_ms < minimum_ms:
        raise EvidenceRefusal("daemon_drain_too_short", elapsedMs=round(elapsed_ms, 3),
                              minimumMs=round(minimum_ms, 3))
    gap = events.get("serving again")
    reported_gap_ms = gap[2].get("gap_ms") if gap is not None and gap[0] >= new_mono else None
    return {"elapsedMonotonicMs": round(elapsed_ms, 3), "minimumMs": round(minimum_ms, 3),
            "remainingAtStopMs": round(remaining_ms, 3), "carriedWitnessMs": carried_ms,
            "witnessAccepted": not fallback,
            "witnessNotWrittenReason": refused[2].get("reason") if refused else None,
            "daemonReportedWallGapMs": reported_gap_ms if type(reported_gap_ms) is int else None}


def await_success(samples_path, host, after_ns, timeout_seconds):
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            samples = read_json_lines(samples_path)
        except FileNotFoundError:
            samples = []
        found = next((sample for sample in reversed(samples)
                      if sample.get("host") == host and sample.get("ok") is True
                      and sample.get("startedNs", 0) >= after_ns), None)
        if found is not None:
            return found
        time.sleep(0.1)
    raise ValueError("no successful exec probe arrived after the handover")


def daemon_identity():
    result = subprocess.run(
        ["systemctl", "show", "--property=MainPID", "--value", "briqyardd.service"],
        check=True, capture_output=True, text=True, timeout=5,
    )
    pid = int(result.stdout.strip())
    if pid <= 1:
        raise ValueError("daemon MainPID is invalid")
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    if Path(f"/proc/{pid}/comm").read_text().strip() != "briqyardd":
        raise ValueError("daemon MainPID does not name briqyardd")
    start_ticks = int(fields[19])
    ticks_per_second = os.sysconf("SC_CLK_TCK")
    return {
        "bootId": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid": pid,
        "startTicks": start_ticks,
        "startMonotonicNs": start_ticks * 1_000_000_000 // ticks_per_second,
    }


def compare_daemons(before_path, after_path):
    before = json.loads(Path(before_path).read_text())
    after = json.loads(Path(after_path).read_text())
    if before.get("bootId") != after.get("bootId"):
        raise ValueError("host boot identity changed during in-place handover")
    if before.get("pid") == after.get("pid") and before.get("startTicks") == after.get("startTicks"):
        raise ValueError("daemon process was not replaced by the handover")
    if not isinstance(after.get("startMonotonicNs"), int) or after["startMonotonicNs"] <= 0:
        raise ValueError("new daemon monotonic start is invalid")
    return {"bootId": after["bootId"], "pidChanged": before["pid"] != after["pid"],
            "startTicksChanged": before["startTicks"] != after["startTicks"],
            "startMonotonicNs": after["startMonotonicNs"], "replaced": True}


def check_unprotected(ticket_path, receipt_dir, machine, namespace):
    fence_path = Path(ticket_path)
    if fence_path.is_symlink():
        raise ValueError("fence state file is a symlink")
    if fence_path.exists():
        raw = fence_path.read_bytes()
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("fence state exceeds its bound")
        fence = json.loads(raw)
    else:
        fence = {}
    if not isinstance(fence, dict):
        raise ValueError("fence state is invalid")
    protected = fence.get("protected_until_ms", {})
    pending = fence.get("pending", {})
    if not isinstance(protected, dict) or not isinstance(pending, dict):
        raise ValueError("fence state maps are invalid")
    if namespace in protected:
        raise ValueError("probe namespace has a retained execution protection")
    for ticket in pending.values():
        if not isinstance(ticket, dict):
            raise ValueError("pending fence ticket is invalid")
        generations = ticket.get("generations", [])
        if not isinstance(generations, list):
            raise ValueError("pending fence generations are invalid")
        if any(not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str)
               or not isinstance(pair[1], int) for pair in generations):
            raise ValueError("pending fence generation entry is invalid")
        if any(isinstance(pair, list) and len(pair) == 2 and pair[0] == namespace
               for pair in generations):
            raise ValueError("probe namespace has a pending fence ticket")
    root = Path(receipt_dir)
    paths = sorted(root.iterdir()) if root.exists() else []
    if len(paths) > 4096:
        raise ValueError("receipt directory exceeds its entry bound")
    total_bytes = 0
    for path in paths:
        if path.suffix != ".json" or path.is_symlink() or not path.is_file():
            raise ValueError("receipt directory contains an unsafe entry")
        total_bytes += path.stat().st_size
        if path.stat().st_size > 4 * 1024 * 1024 or total_bytes > 32 * 1024 * 1024:
            raise ValueError("receipt directory exceeds its byte bound")
        record = json.loads(path.read_bytes())
        if not isinstance(record, dict) or not isinstance(record.get("targets"), list):
            raise ValueError("receipt record is invalid")
        if any(not isinstance(target, dict) or not isinstance(target.get("machine"), str)
               or not isinstance(target.get("namespace"), str) for target in record["targets"]):
            raise ValueError("receipt target is invalid")
        if any(target.get("machine") == machine or target.get("namespace") == namespace
               for target in record["targets"]):
            raise ValueError("probe machine or namespace has a retained execution receipt")
    return {"machine": machine, "namespace": namespace,
            "pendingTicketCount": len(pending), "receiptCount": len(paths), "unprotected": True}


def check_clean_state(ticket_path, receipt_dir):
    fence_path = Path(ticket_path)
    if fence_path.is_symlink():
        raise ValueError("fence state file is a symlink")
    if fence_path.exists():
        if fence_path.stat().st_size > 4 * 1024 * 1024:
            raise ValueError("fence state file is unsafe or too large")
        fence = json.loads(fence_path.read_bytes())
    else:
        fence = {}
    if not isinstance(fence, dict):
        raise ValueError("fence state is invalid")
    pending = fence.get("pending", {})
    protected = fence.get("protected_until_ms", {})
    if not isinstance(pending, dict) or not isinstance(protected, dict):
        raise ValueError("fence state maps are invalid")
    if pending or protected:
        raise ValueError("source host execution fence is not empty")
    check_empty_receipt_dir(receipt_dir)
    return {"pendingTicketCount": 0, "protectedNamespaceCount": 0,
            "receiptCount": 0, "clean": True}


def check_empty_receipt_dir(receipt_dir):
    root = Path(receipt_dir)
    paths = sorted(root.iterdir()) if root.exists() else []
    if paths:
        raise ValueError("source host execution receipt directory is not empty")
    return {"receiptCount": 0, "empty": True}


def mark(path, host, hop, event):
    if host not in {"local", "fc2"} or hop not in {"first", "second", "third"} or event not in {"start", "end"}:
        raise ValueError("invalid handover timing mark")
    entry = {"host": host, "hop": hop, "event": event, "monotonicNs": time.monotonic_ns()}
    target = Path(path)
    with target.open("a", encoding="utf-8") as output:
        output.write(json.dumps(entry, sort_keys=True) + "\n")
        output.flush()
    print(entry["monotonicNs"])


def monitor(samples_path, stop_path, local_command, remote_command):
    target = Path(samples_path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target.touch(mode=0o600, exist_ok=True)
    stop = Path(stop_path)
    finish = threading.Event()

    def run(host, command):
        while not finish.is_set() and not stop.exists():
            started = time.monotonic_ns()
            try:
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, timeout=3, check=False)
                ok = result.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                ok = False
            ended = time.monotonic_ns()
            with target.open("a", encoding="utf-8") as output:
                output.write(json.dumps({"host": host, "startedNs": started,
                                         "endedNs": ended, "ok": ok}, sort_keys=True) + "\n")
                output.flush()
            finish.wait(0.2)

    workers = [threading.Thread(target=run, args=("local", local_command), daemon=True),
               threading.Thread(target=run, args=("fc2", remote_command), daemon=True)]
    for worker in workers:
        worker.start()
    try:
        while not finish.is_set() and not stop.exists():
            finish.wait(0.1)
    finally:
        finish.set()
        for worker in workers:
            worker.join(timeout=5)
        if any(worker.is_alive() for worker in workers):
            raise ValueError("exec observer did not stop within its bound")


def wait_baseline(samples_path):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            samples = read_json_lines(samples_path)
        except FileNotFoundError:
            samples = []
        if all(any(sample.get("host") == host and sample.get("ok") is True for sample in samples)
               for host in ("local", "fc2")):
            return
        time.sleep(0.1)
    raise ValueError("both host exec probes did not establish a successful baseline")


def build_parser():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    tickets = commands.add_parser("tickets")
    tickets.add_argument("state_file")
    compare = commands.add_parser("compare")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--new", type=int, default=0)
    compare.add_argument("--removed", type=int, default=0)
    timing = commands.add_parser("hop")
    timing.add_argument("samples")
    timing.add_argument("marks")
    timing.add_argument("host", choices=("local", "fc2"))
    timing.add_argument("hop", choices=("first", "second", "third"))
    timing.add_argument("--min-ms", type=float, required=True)
    timing.add_argument("--max-ms", type=float, required=True)
    drain = commands.add_parser("drain")
    drain.add_argument("before")
    drain.add_argument("after")
    drain.add_argument("--expiry-ms", type=int, required=True)
    drain.add_argument("--hop", choices=("first", "second", "third"), required=True)
    drain.add_argument("--fallback", action="store_true")
    marker = commands.add_parser("mark")
    marker.add_argument("path")
    marker.add_argument("host", choices=("local", "fc2"))
    marker.add_argument("hop", choices=("first", "second", "third"))
    marker.add_argument("event", choices=("start", "end"))
    observer = commands.add_parser("monitor")
    observer.add_argument("samples")
    observer.add_argument("stop")
    observer.add_argument("--local-arg", action="append", required=True)
    observer.add_argument("--remote-arg", action="append", required=True)
    baseline = commands.add_parser("baseline")
    baseline.add_argument("samples")
    awaited = commands.add_parser("await-success")
    awaited.add_argument("samples")
    awaited.add_argument("host", choices=("local", "fc2"))
    awaited.add_argument("after_ns", type=int)
    awaited.add_argument("--timeout", type=float, default=30)
    daemon = commands.add_parser("daemon")
    daemons = commands.add_parser("compare-daemons")
    daemons.add_argument("before")
    daemons.add_argument("after")
    unprotected = commands.add_parser("unprotected")
    unprotected.add_argument("fence_state")
    unprotected.add_argument("receipt_dir")
    unprotected.add_argument("--machine", required=True)
    unprotected.add_argument("--namespace", required=True)
    clean = commands.add_parser("clean-state")
    clean.add_argument("fence_state")
    clean.add_argument("receipt_dir")
    empty = commands.add_parser("empty-receipts")
    empty.add_argument("receipt_dir")
    commands.add_parser("diagnostic")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "tickets":
            print(json.dumps(read_tickets(args.state_file), separators=(",", ":")))
        elif args.command == "compare":
            print(json.dumps(compare_tickets(args.before, args.after, args.new, args.removed), sort_keys=True))
        elif args.command == "hop":
            print(json.dumps(check_hop(args.samples, args.marks, args.host, args.hop,
                                       args.min_ms, args.max_ms), sort_keys=True))
        elif args.command == "drain":
            print(json.dumps(check_drain(sys.stdin.buffer, args.before, args.after,
                                         args.expiry_ms, args.hop, args.fallback), sort_keys=True))
        elif args.command == "monitor":
            monitor(args.samples, args.stop, args.local_arg, args.remote_arg)
        elif args.command == "baseline":
            wait_baseline(args.samples)
        elif args.command == "await-success":
            print(json.dumps(await_success(args.samples, args.host, args.after_ns, args.timeout),
                             sort_keys=True))
        elif args.command == "daemon":
            print(json.dumps(daemon_identity(), sort_keys=True))
        elif args.command == "compare-daemons":
            print(json.dumps(compare_daemons(args.before, args.after), sort_keys=True))
        elif args.command == "unprotected":
            print(json.dumps(check_unprotected(
                args.fence_state, args.receipt_dir, args.machine, args.namespace
            ), sort_keys=True))
        elif args.command == "clean-state":
            print(json.dumps(check_clean_state(args.fence_state, args.receipt_dir), sort_keys=True))
        elif args.command == "empty-receipts":
            print(json.dumps(check_empty_receipt_dir(args.receipt_dir), sort_keys=True))
        elif args.command == "diagnostic":
            print(json.dumps(summarize_diagnostics(sys.stdin.buffer.read(MAX_DIAGNOSTIC_BYTES + 1)),
                             sort_keys=True))
        else:
            mark(args.path, args.host, args.hop, args.event)
    except EvidenceRefusal as exc:
        print("native handover evidence: " + json.dumps({"code": str(exc), **exc.numbers}),
              file=sys.stderr)
        return 1
    except ValueError as exc:
        label = next((value for phrase, value in DIAGNOSTICS.items()
                      if str(exc).startswith(phrase.decode())), "receipt_invalid")
        print("native handover evidence: " + label, file=sys.stderr)
        return 1
    except Exception:
        print("native handover evidence: invalid or incomplete bounded receipt", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
