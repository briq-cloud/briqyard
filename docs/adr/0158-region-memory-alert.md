# ADR 0158: Alert when a region's committed memory passes 60 % of its capacity

2026-12-02 · Accepted

## Decision

A Grafana rule `Region memory over 60 %` (`briqyard-region-memory`, warning) fires when, for 10 minutes, the sum of `briqyard_memory_mb{kind="used"}` over a region's hosts is more than 0.6 of the sum of `kind="capacity"`. Both series are the daemon's, and the fleet's scrape targets add the `region` and `host` labels (read on production: five hosts in `paris` and `beauharnois`). The threshold is written in the rule, like the pool's 80 %. Its expression and threshold are bound to promtool fixtures (`hack/monitoring/alert-tests.yaml`, `hack/monitoring-alert-check.py`), which now also pin each covered rule's `for`.

## Why

60 % is the owner's figure (SYL-473), set after a measured NA peak of 116.5 GB committed in 14 days against 2 x 114 GB. Where it sits matters: in a two-host region one host holds 0.85 of half the region, 42.5 % of its capacity, and the receiver's roll check refuses to start above that less the floor (about 35 % for `beauharnois`). So at 60 % a roll is already refused and the region has no room to lose a host. The alert is the signal to add capacity or free memory, not an early warning before the roll refuses; a lower threshold would be that. Ten minutes keeps a burst benchmark's peak from paging anyone.

## Not done

The rule has no native-CI case (ADR 0094): driving a region past 60 % holds tens of GB for ten minutes, so it stays proved on its expression and its loaded definition, like `Pool over 80 %`. Hosts that are draining or down are not left out of the sum.
