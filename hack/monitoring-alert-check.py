#!/usr/bin/env python3
"""Bind synthetic promtool fixtures to Grafana rules; optionally execute promtool."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "hack/monitoring/alert-tests.yaml"
SOURCE = ROOT / "hack/monitoring/grafana/alerting.yaml"
# Each rule the fixtures cover, with the `for`, the threshold and the severity its Grafana evaluation must keep.
UIDS = {
    "briqyard-host-condition": ("1m", {"type": "gt", "params": [0]}, "warning"),
    "briqyard-out-of-room": ("15m", {"type": "gt", "params": [0]}, "warning"),
    "briqyard-refused-with-room": ("0s", {"type": "gt", "params": [4.5]}, "warning"),
    "briqyard-host-pressure": ("15m", {"type": "gt", "params": [0]}, "warning"),
    "briqyard-backup-failed": ("0s", {"type": "gt", "params": [0]}, "warning"),
    "briqyard-region-memory-warning": ("10m", {"type": "gt", "params": [0.35]}, "warning"),
    "briqyard-region-memory-critical": ("10m", {"type": "gt", "params": [0.6]}, "critical"),
    "briqyard-host-memory": ("5m", {"type": "lt", "params": [8589934592]}, "warning"),
    "briqyard-raid-degraded": ("2m", {"type": "lt", "params": [1]}, "critical"),
    "briqyard-zpool-unhealthy": ("2m", {"type": "gt", "params": [0]}, "critical"),
    "briqyard-root-disk": ("15m", {"type": "gt", "params": [0.8]}, "warning"),
    "briqyard-root-disk-full": ("5m", {"type": "gt", "params": [0.9]}, "critical"),
    "briqyard-nvme-wear": ("15m", {"type": "gt", "params": [79]}, "warning"),
    "briqyard-nvme-media-errors": ("0s", {"type": "gt", "params": [0]}, "warning"),
    "briqyard-nvme-warning": ("15m", {"type": "gt", "params": [0]}, "critical"),
    "briqyard-disk-health-unread": ("15m", {"type": "lt", "params": [1]}, "warning"),
    "briqyard-disk-health-missing": ("30m", {"type": "gt", "params": [0]}, "warning"),
}
COMPARISONS = {"gt": ">", "lt": "<"}
LARGEST_SLOT_MB = "16384"  # the install's default, filled in as hack/render-alerting.sh does


def check_binding(source, fixture):
    rules = {rule["uid"]: rule for group in source["groups"] for rule in group["rules"]}
    covered = set()
    count = 0
    for test in fixture["tests"]:
        uid = test["name"].split(":", 1)[0]
        if uid not in UIDS:
            raise ValueError(f"unexpected fixture rule: {uid}")
        rule = rules[uid]
        data = {item["refId"]: item["model"] for item in rule["data"]}
        evaluator = data["C"]["conditions"][0]["evaluator"]
        if (rule["condition"] != "C" or data["C"]["type"] != "threshold"
                or data["C"]["expression"] != "A" or not data["A"]["instant"]
                or len(data["C"]["conditions"]) != 1
                or (rule["for"], evaluator, rule["labels"]["severity"]) != UIDS[uid]
                or rule["noDataState"] != "OK"
                or rule["execErrState"] != "Error"):
            raise ValueError(f"review changed Grafana evaluation policy: {uid}")
        query_of_a = data["A"]["expr"].replace("@LARGEST_SLOT_MB@", LARGEST_SLOT_MB)
        expected = f'({query_of_a}) {COMPARISONS[evaluator["type"]]} bool {evaluator["params"][0]}'
        for query in test["promql_expr_test"]:
            if query["expr"] != expected:
                raise ValueError(f"fixture expression/threshold differs from Grafana: {test['name']}")
            count += 1
        covered.add(uid)
    if covered != set(UIDS):
        raise ValueError("fixtures must cover every operational alert rule")
    return count


def main():
    import yaml  # python3-yaml, also used by the existing packaging checks in CI.

    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-source", action="store_true")
    mode.add_argument("--promtool", type=Path, help="explicit, already-verified executable")
    args = parser.parse_args()
    count = check_binding(yaml.safe_load(SOURCE.read_text()), yaml.safe_load(FIXTURE.read_text()))
    print(f"Grafana source binding: {count} expression expectations", flush=True)
    if args.promtool:
        executable = args.promtool.resolve(strict=True)
        subprocess.run([str(executable), "test", "rules", str(FIXTURE)], check=True, timeout=30)


if __name__ == "__main__":
    main()
