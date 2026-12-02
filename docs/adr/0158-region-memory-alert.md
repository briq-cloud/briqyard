# ADR 0158: Alert when a region's committed memory passes 35 % and 60 % of its capacity

2026-12-02 · Accepted

## Decision

Two Grafana rules on the same ratio, for 10 minutes each: the sum of `briqyard_memory_mb{kind="used"}` over a region's hosts over the sum of `kind="capacity"`.

| Rule | uid | Above | Severity |
|---|---|---|---|
| `Region memory over 35 %` | `briqyard-region-memory-warning` | 0.35 | warning |
| `Region memory over 60 %` | `briqyard-region-memory-critical` | 0.6 | critical |

Both series are the daemon's, and the fleet's scrape targets add the `region` and `host` labels. The thresholds are written in the rules, like the pool's 80 %. Their expressions and thresholds are bound to promtool fixtures (`hack/monitoring/alert-tests.yaml`, `hack/monitoring-alert-check.py`), which now also pin each covered rule's `for` and severity.

## Why

A host rolled out of a region leaves the others to carry its machines. In a region of two hosts of 114 000 MB, a peak of 116 500 MB committed is 51 % of the region's 228 000 MB: a 60 % rule alone would not fire at that peak, and it sits past the limit a roll can hold. A roll check that keeps one host's room at the 0.85 fill ceiling less the size of the largest machine it must place (16 384 MB plus 256 MB of VMM overhead) allows 96 900 - 16 640 = 80 260 MB, 35 % of that region (42.5 % before the margin). So the warning at 35 % is where such a roll starts to be refused, the early signal to free memory or add a host. At 60 % the other host cannot hold the region at the ceiling at all: critical. The margin is taken once per region, not per host: for three equal hosts the check keeps two hosts' room less one margin, (2 x 96 900 - 16 640) / 342 000 = 51.8 % (56.7 % before the margin), so there the warning comes first by a wider margin. Ten minutes lets a burst shorter than that pass; a burst that holds tens of GB for the full ten minutes on top of a quiet region does cross 35 %, and that is the warning working.

## Not done

The rules have no native-CI case (ADR 0094): driving a region past 35 % holds tens of GB for ten minutes, so they stay proved on their expressions and their loaded definitions, like `Pool over 80 %`. A draining host stays in both sums (the fleet keeps scraping it). A host that is down drops out of both, because its scrape fails and it has no samples; `Not answering` covers that. The ratio is then the surviving hosts' fill alone: it rises only if the survivors are fuller than the region was, and the annotation's "over N % of its hosts' memory" describes the hosts that report.
