# ADR 0209: The daemon reports the host's disk health

Date: 2026-12-30 · Status: accepted · Amends: [ADR 0054](0054-monitoring-beside-the-fleet.md) (what is scraped and alerted)

## Context

Nothing watched a host's system RAID, its pool's state, its root filesystem or its drives' own
health. mdadm and ZED mail `root`, and no mailer is installed: a failed disk of a mirror would be
seen when the second one fails.

## Decisions

- **In the daemon, not another exporter.** node_exporter covers md, the root filesystem and the
  pool's state, not an NVMe drive's wear or media errors; those need another tool. It would also be
  a second service to install and a second path to scrape on every host. The daemon already runs as
  root and is already scraped through the fleet.
- **Read from the kernel, no tool.** `/sys/block/md*/md`, `/proc/spl/kstat/zfs/<pool>/state`,
  `statvfs("/")` and the NVMe health log (log page 02h) through the admin ioctl. None needs a
  package, and reading the pool's state does not go through `zpool`, which hangs on a suspended pool.
- **A read that hangs holds nothing.** Each source is read every minute on a plain thread of its own,
  one at a time. After 30 s the source is reported unread; a scrape, the tick and a hand-over never
  wait for it.
- **Unread is a value, never "healthy".** `briqyard_host_health_read{source}` is 0 and the source's
  figures are absent.
- **A host that stops reporting is an alert, a host that never did is not.** The rule compares with
  the last seven days, so an older daemon is silent and no list of versions is kept.

| Alert | Threshold | Why |
|---|---|---|
| RAID array, pool | not healthy for 2 min | redundancy is already lost |
| Root disk | over 80 % (warning), 90 % (critical) | 80 % leaves days at any normal growth; at 90 % writes of the daemon's state are near failing |
| NVMe wear | 80 % of rated endurance | time to order a drive; the figure is the vendor's estimate and may pass 100 |
| NVMe media errors | any in 24 h | a healthy drive has none; the alert clears, the count stays on the series |
| NVMe critical warning | any bit for 15 min | the drive's own verdict; 15 min passes a short temperature excursion |

## Consequences

- Not watched: ZFS read, write and checksum errors of an online pool, the two copies of an array
  differing while in sync, SATA drives' own health, and an array the kernel never assembled.
- The rules are provisioned by `hack/install-monitoring.sh`: an installed monitoring gets them when it
  runs again. Before the daemons report, they are silent.
