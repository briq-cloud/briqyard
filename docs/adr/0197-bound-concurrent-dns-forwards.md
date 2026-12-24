# ADR 0197: Bound concurrent DNS forwards

Date: 2026-12-24 · Status: accepted

## Context

The gateway's resolver forwards a guest's query on its own task and UDP socket, and waits up to
4 s for each upstream. The number in flight had no bound, and the daemon's descriptors
(`LimitNOFILE=65536`) serve every machine of the host.

## Decision

Bound the forwards in flight. A query above a bound is dropped with no answer, counted in
`briqyard_dns_forwards_dropped_total`, and not logged.

| Bound | In flight | Why |
|---|---|---|
| a machine | 128 | a resolver asks A and AAAA at once: 64 lookups in parallel, meant for a parallel install or a busy CI job |
| a gateway (namespace) | 256 | two machines at their bound |
| the host | 1024 | under 2 % of the daemon's descriptors |

The bounds are constants, not config. Internal names are answered from memory and are not
counted.

A dropped query looks like a lost datagram, and no negative answer is cached. A guest's
`/etc/resolv.conf` sets no timeout, so glibc, musl and Go ask again within their default of 5 s;
a program with its own resolver settings follows those. `SERVFAIL` would reach the program as a failed lookup.

A bound of 32 a machine was considered. It is 16 lookups in parallel, which an ordinary install
passes, and each drop then costs the program a resolver timeout.

The numbers are chosen from resolver behaviour, not measured under load. The drop counter shows
when a bound is reached.
