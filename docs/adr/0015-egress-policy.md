# ADR 0015: Egress policy per machine: open, via a gateway, or none

Date: 2026-10-20 · Status: accepted

## Context

A credential gateway puts a placeholder in the sandbox and swaps the real value in at a proxy the sandbox reaches through `HTTPS_PROXY`. A sandbox that can open any connection can bypass the proxy: the exfiltration side needs the host. The usual design enforces on the host and injects outside the VM (per-sandbox nftables on the node, or policy and credentials on the host).

## Decisions

**Egress is a property of the machine, generic, not credential-specific.** `egress` on create and on PATCH:

| Mode | May reach | DNS answers |
|---|---|---|
| `open` (default) | its tenant, the internet through NAT | internal names, then upstream |
| `via: <machine>` | only that machine of its tenant (any port) and the host gateway on 53; no sibling, no internet | internal names only; the proxy resolves the outside |
| `none` | its tenant; no internet | internal names only |

**Enforced where the host sees the port, never by the guest.** `via` and `none` are rendered into the bridge-family table beside the source pins (ADR 0012): a drop rule keyed on the pinned source address and the allowed destinations, before the accept. The guest's `HTTPS_PROXY` is a courtesy for compliant clients; a client that ignores it reaches nothing. `none` keeps the tenant network and drops the route out in the inet forward chain. It drops routed packets both ways (amended 2026-12-24): while its policy is `none`, a machine receives nothing on a routed flow it opened earlier. Endpoints, probes, DNS and exec come from the host and do not cross that chain.

**DNS follows the policy.** The tenant resolver keeps a set of addresses that get internal answers only; an outside name from them is answered NXDOMAIN, not forwarded. Not REFUSED: glibc and Go fail at once on it, musl ignores it and waits out its 5 s timeout (`res_msend.c`); NXDOMAIN is final for all three.

**The resolver forwards only for a machine registered as open** (amended 2026-12-15). Each source is registered with the resolver as open or inside; one that is not registered gets internal names only and is dropped for any other name: no answer, no forward. Dropped, not NXDOMAIN, so a machine the daemon has not registered yet retries instead of caching a negative answer. The closed state at start is the empty registry, not a flag: a daemon that starts serves every gateway's DNS before it re-registers the machines, and the machines it adopts keep running meanwhile, so a query may reach a new socket from a machine whose old policy the new tables omit (its `via` target is gone) or restrict. That source is not registered, so it is never forwarded, however long its datagram was queued or whichever tables were up when it was sent.

A machine is registered on the paths that put it in the tables: at start, from the tables rendered for the machines trusted then (the machines kept inside as they render, the open ones only after the tables applied, so a refused apply leaves them dropped, and a live restriction the records no longer show is never lifted early); at attach and at activation (an adopted or assigned machine), before its link goes up and put back as it was if that is refused; on a policy change. A change that keeps a machine inside registers it before the tables change; one that lets it out registers it after. Detach and stop remove the registration. Registration is a cutoff on new admissions: a query handler that already read a source as open may still finish, or retry, its upstream send after a tightening. The cost is that an open machine's outside lookups are dropped, and retried by its resolver, from the gateway's first bind until the start has registered it.

**A machine's policy is applied at every start and withdrawn at every stop**, like its pin, and re-applied from the records at daemon start. Changing `via` to a gateway that does not exist in the tenant is refused.

**The injector is never the daemon.** Credentials are terminated and swapped in a process that holds one team's secrets, not in the root process every tenant shares. That rules out a proxy inside `briqyardd`; it does not decide who starts the gateway machine.

## Who runs the gateway machine

The daemon, as the tenant's gateway: ADR 0016 (decided 2026-10-20). The credential program is the control plane's choice.

## Consequences

- A `via` machine cannot reach its siblings: a stack whose sandbox needs its database goes through `none` plus an allow-list, which is the next mode.
- The policy is IPv4; IPv6 from tenants is dropped already (ADR 0012).
- A gateway machine destroyed under `via` machines leaves their policy as it is: they reach nothing (its address is not handed out while a policy names it), and their next start is refused until `egress` names a machine that exists.
- e2e: a `via` machine reaches the gateway and nothing else, a `none` machine reaches a sibling and not the internet, an outside name is refused for both, `open` is unchanged.
