# ADR 0152: The vsock handshake waits 15 s for its `OK`, and guest dispatch is bounded at 20 s

2026-11-30 · Status: implemented candidate; validation pending

## Context

An exec on a machine whose guest floods its disk (fio, 4 jobs, direct I/O, at the disk ceilings)
failed with `vsock connect: deadline has elapsed` in 7 of 150 attempts; its p95 was 5.7 s and its slowest
10.5 s. Firecracker answers the `CONNECT` line from the same event loop that serves the machine's
block devices. A thread sampler on the host found that loop in uninterruptible sleep (host
writeback, `balance_dirty_pages`) in 74% of samples, with runs up to about 6 s. `dial` waited 5 s
for the `OK`, and the exec paths bounded the whole dispatch (handshake, request, first answer) at
10 s.

## Decisions

**Silence is waited out on the one connection, not retried.** `dial` waits up to 15 s
(`HANDSHAKE_WAIT`) for the `OK`, over twice the longest stall measured. A second connection
would be accepted by the same stalled loop and answer no sooner, and dropping the first one
throws away its place. Resets before the `OK` are still retried as ADR 0091 says. A handshake
that stays silent fails as `vsock connect: no answer within 15s`; nothing was written, so
nothing reached the guest.

**Machine exec, session, file-stream and ping dispatch are bounded at 20 s**
(`GUEST_DISPATCH`, `machine/exec.rs`: the `/v1/machines/:id/exec` routes), longer than the handshake,
so a slow handshake is not cut by the caller's bound and a silent one reports its own error.
Before, those bounds were 10 s and the handshake's own wait never got to run in full. These
dispatches hold no machine lock.

**Scoped and guarded execution keep their 10 s bounds.** Their ping and dispatch run while the
machine's execution turns are held, and every other scoped exec on the machine waits 10 s for
those turns. Their handshake is now cut at 10 s (5 s before), so a stall of 5 to 10 s no longer
fails them; the turns can be held up to 10 s per step instead of about 5 s.

**The probe kill path keeps its old bound.** The best-effort guest shutdown before a probe kills
a machine, which runs under the machine's lock, is bounded at 5 s: the kill follows whatever the
guest answers, so it does not wait out the longer handshake.

**Control bounds unchanged.** Control exchanges (`CONTROL_TIMEOUT`, freeze, thaw, sync,
destination control) keep their 10 s bounds: a longer freeze holds the guest's filesystem longer,
and those paths were not measured here. The handshake inside them is now cut at 10 s instead of
failing at 5 s, so sync and freeze can hold the source machine's lock up to 10 s on a silent
handshake. An exec still runs at most once (ADR 0091).

## Cost

Pings with no outer bound (settling, adopting and binding assigned runs, sealing and starting
templates) now wait up to 15 s for a silent handshake instead of 5 s; settling holds the
namespace and machine locks across it. Their read after the handshake had no bound before
either. Each of the four reset attempts gets its own wait, so `dial` alone can take about 60 s
when resets and silences alternate; callers with a bound cut it there.

briq's provider gives a sync exec its command timeout plus 15 s: a 15 s handshake followed by a
command that uses its whole timeout reaches that deadline, so the provider's margin is raised
above `GUEST_DISPATCH` alongside this change.

An exec to a guest that is really gone, rather than slow, now fails after up to 15 s of handshake
instead of 5 s, unless the socket is refused or reset first (the usual case for a stopped VMM).

