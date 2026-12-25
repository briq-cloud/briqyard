# ADR 0201: A pull connects to public addresses only

Date: 2026-12-25 · Status: accepted

## Context

A pull connects wherever the registry and its answers say. It is meant to read from registries on the internet and from the ones the operator configured.

## Decisions

- Every request of a pull goes through one transport, `image/dial.rs`. `oci-client` 0.20 takes one; 0.14 did not.
- A pull connects to an address of the public internet that is not one of the host's own: IPv4 outside the special-purpose blocks, IPv6 in `2000::/3` outside the protocol, documentation and tunnel blocks.
- A name is resolved to such addresses only, and those are the ones connected to. An address written in a URL is checked before it is used.
- The exceptions are the origins (scheme, host, port) of `registry_mirrors` and `registries`, wherever they are, a redirect to one included.
- The transport follows redirects, ten at most, each checked. A login is not carried to another origin.
- No proxy is taken from the environment: it would choose the address.
- A login service on another origin than its registry is still used (`gitlab.com` for `registry.gitlab.com`): the one the registry itself names, over HTTPS. `oci-client` 0.20 refuses it unless told.
- A manifest, a login or an error answer is held in memory up to 4 MiB; a blob is streamed (ADR 0200 bounds it).
- A pull's error says the status and, of a registry's answer, its standard error codes only.

## Consequences

- A registry off the public internet must be in the config. So must a private store its blobs redirect to.
- A host that reaches the internet only through NAT64 or a proxy cannot pull.
- A public registry answers as before.
