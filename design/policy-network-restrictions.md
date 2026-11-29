<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# Network restrictions

An organization can limit where its members sign in and reach its stores from. The server enforces it, because only the server sees the address of a request; clients display the ranges and nothing more.

## Key

| Key | Values | Default | Scope | Enforced by |
|---|---|---|---|---|
| `allowed_networks` | list of CIDR ranges, 1 to 64 entries | none (every address) | `server` | the server, on sign-ins and on every authenticated request concerning the organization |

The key is server-scoped (see [Scopes](policies.md#the-orgpolicy-entry)): a client that does not know it loses nothing, and a server that does not know it refuses the entry at admission.

## Enforcement

- **Address.** The server already derives the client's address with `net::client_address`: the peer, or the right-most `X-Forwarded-For` address that is not a trusted proxy when the peer is one of the configured `trusted_proxies`. The same address serves the check, so a deployment behind a proxy needs that list, as it does for its audit events today.
- **Requests.** `OrgAccess::load_any_version`, through which every authenticated request concerning an organization resolves its session, refuses one from outside the ranges with `403` and code `policy` naming `allowed_networks`; `app::wrap` audits it as `request.refused` like every refused request. The organization's ranges and the operator's both apply: an address must lie in a range of each.
- **Sign-in.** A sign-in has no organization yet. The server refuses to issue a session from an address that none of the person's organizations allows when every one of them sets `allowed_networks`; otherwise the session is issued and each request is checked.
- **Lock-out.** The server refuses an `org.policy` entry setting `allowed_networks` that excludes the address of the request appending it, so an admin cannot lock themselves out by mistake. Break-glass sign-in belongs to the server's operator and is not affected.

## Exemptions

- **Offline reads** on phones keep working, because no request is made; they are reported when the phone reconnects from an allowed address.
- **Machines** are not exempt by default. A later per-role or per-machine form (`allowed_networks_machines`) covers the Kubernetes bridge and CI, whose addresses differ from offices.
- **The console** is checked like every client; it reaches the server only through authenticated requests.
- **SCIM** requests come from the identity provider with a SCIM token, not from members, and are not checked.

## Operator layer

The operator may set `allowed_networks` in the server's `[policy]` table. The server publishes it in `ServerInfo.policy` with scope `server`, holds every organization to it, and refuses to start with a value it cannot parse.

## Limits

An address is weak evidence: a member who can reach an allowed network through a VPN passes, and a shared egress address admits everyone behind it. The restriction reduces exposure of stolen sessions and device keys; it does not identify a person.

## Tests

- Server unit tests for range parsing and the lock-out check.
- Server integration tests: a request from outside refused and audited, one through a trusted proxy with an allowed forwarded address accepted, one with a forged `X-Forwarded-For` from an untrusted peer refused, and a sign-in refused when every organization forbids the address.
