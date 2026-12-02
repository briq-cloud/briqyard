# ADR 0158: Alert when a region's committed memory passes 60 % of its capacity

2026-12-02 · Accepted

## Decision

A Grafana rule `Region memory over 60 %` (`briqyard-region-memory`, warning) fires when, for 10 minutes, the sum of `briqyard_memory_mb{kind="used"}` over a region's hosts is more than 0.6 of the sum of `kind="capacity"`. Both series are the daemon's, and the fleet's scrape targets add the `region` and `host` labels (read on production: five hosts in `paris` and `beauharnois`). The threshold is written in the rule, like the pool's 80 %. Its expression and threshold are bound to promtool fixtures (`hack/monitoring/alert-tests.yaml`, `hack/monitoring-alert-check.py`), which now also pin each covered rule's `for`.

## Why

60 % is the owner's figure (SYL-473), set after a measured NA peak of 116.5 GB committed in 14 days on two hosts of 114 000 MB reported capacity (`kind="capacity"`), which is 51 % of the region: **the peak was below the threshold**, and the alert first fires at 136.8 GB. It sits past the roll's own limit. The receiver's roll check (up-lab/briq#1043, `regional_memory`) leaves one host's room at the 0.85 fill ceiling less its floor (16 384 MB plus 256 MB of VMM overhead): 96 900 - 16 640 = 80 260 MB, 35 % of this region, 42.5 % before the floor. In a three-host region of equal hosts the check keeps two hosts' room and refuses above about 52 % (57 % before the floor). So at 60 % a roll is already refused: the alert asks for capacity or freed memory, it is not an early warning before the refusal, and a lower threshold would be. Ten minutes keeps a burst benchmark's peak from paging anyone.

## Not done

The rule has no native-CI case (ADR 0094): driving a region past 60 % holds tens of GB for ten minutes, so it stays proved on its expression and its loaded definition, like `Pool over 80 %`. A draining host stays in both sums (the fleet keeps scraping it). A host that is down drops out of both, because its scrape fails and it has no samples; `Not answering` covers that.
