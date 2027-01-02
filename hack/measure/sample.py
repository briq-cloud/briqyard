#!/usr/bin/env python3
"""sample.py CGROUP OUT: one line per 5 ms of the cgroup's memory until killed."""
import sys, time

group, out = sys.argv[1], open(sys.argv[2], "w", buffering=1)
while True:
    try:
        stat = dict(line.split() for line in open(group + "/memory.stat"))
        current = open(group + "/memory.current").read().strip()
    except OSError:
        break
    out.write(f"{time.monotonic():.4f} {current} {stat['slab_reclaimable']} {stat['file']} "
              f"{stat['pgsteal']} {stat['anon']} {stat['file_dirty']} {stat['file_writeback']}\n")
    time.sleep(0.005)
