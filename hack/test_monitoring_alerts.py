import copy
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("alerts", Path(__file__).with_name("monitoring-alerts-check.py"))
alerts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(alerts)


class TestConfig(unittest.TestCase):
    def test_only_the_declared_timings_differ(self):
        prod = alerts.production_rules()
        test = alerts.test_overrides(prod)
        for g, tg in zip(prod["groups"], test["groups"]):
            self.assertEqual(tg["interval"], alerts.EVALUATION_INTERVAL)
            for r, tr in zip(g["rules"], tg["rules"]):
                want = dict(r)
                if r["uid"] in alerts.FOR_OVERRIDES:
                    want["for"] = alerts.FOR_OVERRIDES[r["uid"]]
                self.assertEqual(tr, self.declared(want), r["uid"])
        self.assertEqual(test["contactPoints"], prod["contactPoints"])

    def declared(self, rule):
        """`rule` with the job's declared keepFiringFor and expression changes."""
        want = copy.deepcopy(rule)
        if want["uid"] in alerts.KEEP_OVERRIDES:
            want["keepFiringFor"] = alerts.KEEP_OVERRIDES[want["uid"]]
        if want["uid"] in alerts.EXPR_OVERRIDES:
            query = next(d for d in want["data"] if d["refId"] == "A")["model"]
            query["expr"] = query["expr"].replace(*alerts.EXPR_OVERRIDES[want["uid"]])
        return want

    def test_a_scaled_wait_is_never_zero_and_one_burst_cannot_fire(self):
        for d in (*alerts.FOR_OVERRIDES.values(), *alerts.KEEP_OVERRIDES.values()):
            self.assertGreater(alerts.seconds(d), 0)
        for uid in ("briqyard-out-of-room", "briqyard-host-pressure"):
            window = alerts.EXPR_OVERRIDES[uid][1].strip("[]")
            self.assertGreater(alerts.seconds(alerts.FOR_OVERRIDES[uid]), alerts.seconds(window) + 15)  # plus a scrape

    def test_every_override_changes_its_rule(self):
        rules = {r["uid"]: r for g in alerts.production_rules()["groups"] for r in g["rules"]}
        self.assertLessEqual(set(alerts.KEEP_OVERRIDES), set(rules))
        for uid, (old, _) in alerts.EXPR_OVERRIDES.items():
            self.assertIn(old, next(d for d in rules[uid]["data"] if d["refId"] == "A")["model"]["expr"])

    def test_a_job_threshold_replaces_the_rules_own_and_nothing_else(self):
        prod = alerts.production_rules()
        with mock.patch.dict(alerts.THRESHOLDS, {"briqyard-host-memory": 123}):
            test = alerts.test_overrides(prod)
        rules = {r["uid"]: r for g in test["groups"] for r in g["rules"]}
        for r in (r for g in prod["groups"] for r in g["rules"]):
            want = copy.deepcopy(r)
            want["for"] = alerts.FOR_OVERRIDES.get(r["uid"], r["for"])
            want = self.declared(want)
            if r["uid"] == "briqyard-host-memory":
                next(d for d in want["data"] if d["refId"] == "C")["model"]["conditions"][0]["evaluator"]["params"] = [123]
            self.assertEqual(rules[r["uid"]], want, r["uid"])

    def test_slack_message(self):
        doc = {"attachments": [{"title": "[FIRING:1] Not answering briqyard (local)", "text":
               "**Firing**\n\nValue: A=0\nLabels:\n - alertname = Not answering\n - instance = local\n - region = \nAnnotations:\n - summary = x\n"
               "\n**Resolved**\n\nValue: A=1\nLabels:\n - alertname = Not answering\n - instance = other\n"}]}
        got = alerts.parse_slack(doc)
        self.assertEqual([a["status"] for a in got], ["firing", "resolved"])
        self.assertEqual(got[0]["labels"], {"alertname": "Not answering", "instance": "local"})
        self.assertEqual(got[1]["labels"]["instance"], "other")

    def test_episodes(self):
        self.assertEqual(alerts.episodes(["firing", "firing", "resolved"]), (1, 1))
        self.assertEqual(alerts.episodes(["firing", "resolved", "firing", "firing", "resolved"]), (2, 2))

    def test_threshold_is_substituted_as_a_number(self):
        prod = alerts.production_rules()
        rule = next(r for g in prod["groups"] for r in g["rules"] if r["uid"] == "briqyard-slots-small")
        cond = next(d for d in rule["data"] if d["refId"] == "C")["model"]["conditions"][0]["evaluator"]
        self.assertEqual(cond["params"], [alerts.LARGEST_SLOT_MB])

    def test_every_rule_has_a_case_or_a_reason(self):
        covered = {"briqyard-not-answering", "briqyard-host-condition", "briqyard-crash-loop", "briqyard-backup-failed",
                   "briqyard-out-of-room", "briqyard-host-pressure", "briqyard-slots-small", "briqyard-host-memory"}
        uncovered = {"briqyard-refused-with-room",  # a fleet that refuses with room is a fault no runner makes: promtool
                     "briqyard-pool-full",  # ADR 0094: a pool over 80 % needs tens of GB of disk
                     "briqyard-registry-backup-stale",  # three hours of silence: no sandbox runner waits that long
                     "briqyard-registry-backup-failing",  # a store that refuses writes: the stale rule covers the same hours
                     "briqyard-registry-backup-write-rate",  # a day of writes: the bucket's version limit takes days to reach
                     "briqyard-region-memory-warning",  # 35 % and 60 % of a region's memory held for ten minutes: tens of GB;
                     "briqyard-region-memory-critical",  # the expressions have promtool fixtures
                     # A failed or worn disk and a full root disk are not made on a runner; promtool fixtures cover them.
                     "briqyard-raid-degraded",
                     "briqyard-zpool-unhealthy",
                     "briqyard-root-disk",
                     "briqyard-root-disk-full",
                     "briqyard-nvme-wear",
                     "briqyard-nvme-media-errors",
                     "briqyard-nvme-warning",
                     "briqyard-disk-health-unread",
                     "briqyard-disk-health-missing"}
        uids = {r["uid"] for g in alerts.production_rules()["groups"] for r in g["rules"]}
        self.assertEqual(uids, covered | uncovered)

    def test_seconds(self):
        self.assertEqual(alerts.seconds("2m"), 120)
        self.assertEqual(alerts.seconds("1m30s"), 90)
        self.assertEqual(alerts.seconds(0), 0)
        self.assertEqual(alerts.seconds(120_000_000_000), 120)


if __name__ == "__main__":
    unittest.main()
