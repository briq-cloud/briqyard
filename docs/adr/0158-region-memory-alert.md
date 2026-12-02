# ADR 0158: Alert when a region's committed memory passes 35 % and 60 % of its capacity

2026-12-02 · Accepted

## Decision

Two Grafana rules on the same ratio, for 10 minutes each: the sum of `briqyard_memory_mb{kind="used"}` over a region's hosts over the sum of `kind="capacity"`.

| Rule | uid | Above | Severity |
|---|---|---|---|
| `Region memory over 35 %` | `briqyard-region-memory-warning` | 0.35 | warning |
| `Region memory over 60 %` | `briqyard-region-memory-critical` | 0.6 | critical |

Both series are the daemon's, and the fleet's scrape targets add the `region` and `host` labels (read on production: five hosts in `paris` and `beauharnois`). The thresholds are written in the rules, like the pool's 80 %. Their expressions and thresholds are bound to promtool fixtures (`hack/monitoring/alert-tests.yaml`, `hack/monitoring-alert-check.py`), which now also pin each covered rule's `for` and severity.

## Why

SYL-473 measured a NA peak of 116.5 GB (decimal, 116 500 MB) committed in 14 days on two hosts of 114 000 MB reported capacity (`kind="capacity"`): 51 % of the region. A 60 % rule alone would not have fired in that incident, and it sits past the roll's own limit. The receiver's roll check (up-lab/briq#1043, `regional_memory`) keeps one host's room at the 0.85 fill ceiling less its floor (16 384 MB plus 256 MB of VMM overhead): 96 900 - 16 640 = 80 260 MB, 35 % of this region (42.5 % before the floor). So the warning at 35 % is where a roll starts being refused, the early signal to free memory or add a host. At 60 % the other host cannot hold the region at the ceiling at all: critical. The floor is taken once per region, not per host: in a three-host region of equal hosts the check keeps two hosts' room less one floor, (2 x 96 900 - 16 640) / 342 000 = 51.8 % (56.7 % before the floor), so there the warning comes first by a wider margin. Ten minutes lets a burst shorter than that pass; a burst benchmark that holds its 36 GB for the full ten minutes on top of a quiet region does cross 35 %, and that is the warning working.

## Not done

The rules have no native-CI case (ADR 0094): driving a region past 35 % holds tens of GB for ten minutes, so they stay proved on their expressions and their loaded definitions, like `Pool over 80 %`. A draining host stays in both sums (the fleet keeps scraping it). A host that is down drops out of both, because its scrape fails and it has no samples; `Not answering` covers that. The ratio is then the surviving hosts' fill, so a two-host region at 30 % whose other daemon stays unreachable for ten minutes reads about 60 % and fires both rules; the annotation's "over N % of its hosts' memory" then describes the hosts that report, and the page is right that the region lost a host.
