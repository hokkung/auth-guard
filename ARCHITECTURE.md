# Architecture

High-level shape of auth-guard: what the pieces are, how they fit, and why the boundaries sit where they do.
For the per-request check order see [FLOW.md](FLOW.md).
For operator-facing configuration see [README.md](README.md).

## System context

auth-guard is a single Go binary that terminates public auth traffic and forwards a fixed allowlist of Ory Kratos self-service endpoints.
Kratos is never reachable from the internet; auth-guard is the only process with a public listener.

```mermaid
flowchart LR
    C[Browsers, mobile, SPA] --> E[Cloudflare<br/>DDoS, WAF, per-IP limits,<br/>bot score, Turnstile]
    E -->|origin locked to the edge| G[auth-guard<br/>:8080 public, :9090 admin]
    G --> K[Ory Kratos<br/>:4433 public, :4434 admin]
    G <--> R[(Redis<br/>velocity, pass uses)]
    G <--> P[(Postgres<br/>reputation, identifier bans)]
    G --> V[CAPTCHA provider<br/>siteverify]
    K --> KD[(Kratos DB)]
    O[Operators] -.private.-> G
```

Three owners, no overlap.

Cloudflare owns traffic-shaped defence: volumetric attacks, per-IP rate limits, IP and ASN and country blocking, bot and fingerprint detection, and the Turnstile widget.
Kratos owns identity, credentials, sessions, and flow state.
auth-guard owns admission: who gets to talk to Kratos at all, how often, and under what proof of humanity.
It stores no credentials and no session state of its own.

The boundary is the request body and the upstream response.
Cloudflare sees neither the parsed identifier nor Kratos's verdict, which is exactly what per-identifier limits and identity reputation need, so those stay at the origin.
Everything that only needs the packet or the TLS handshake was removed from this codebase rather than duplicated.

This split is only sound while the origin is unreachable except through the edge - Authenticated Origin Pulls, a `cloudflared` Tunnel, or a firewall pinned to the edge's published ranges.
An exposed origin IP bypasses every edge control at once, and auth-guard's per-flow IP limits are the only thing left standing.

## Process model

One binary, several entry modes, selected by flag in [main.go](cmd/serve/main.go).

| Mode | Flag | Purpose |
|---|---|---|
| Serve | default | Run the public and admin HTTP servers |
| Validate | `-validate` | Load and validate config, log the effective policy, exit |
| Migrate | `-migrate` | Apply the embedded schema, exit |
| Reap once | `-reap-now` | Delete reputation rows past retention, exit |

Serve mode runs two listeners.
The public listener carries the proxy; the admin listener carries `/healthz` and `/readyz` and defaults to loopback so health probes never share the attack surface.

Startup is fail-fast.
Config load, Redis ping, Postgres connect and migrate, and CAPTCHA verifier construction all happen before the listeners bind, so a misconfigured instance never accepts traffic.
Shutdown is signal-driven: `SIGINT`/`SIGTERM` cancels the root context, both servers drain within `GUARD_SHUTDOWN_TIMEOUT`, then the outcome channel closes and dependencies close in reverse order of construction.

## Package layout and dependency direction

```mermaid
flowchart TD
    A[cmd/serve<br/>wiring, servers, lifecycle] --> B[internal/config]
    A --> C[internal/guard]
    A --> D[internal/redisstore]
    A --> E[internal/postgres]
    A --> F[internal/captcha]
    B --> C
    D --> C
    E --> C
    F -.satisfies Challenger.-> C
```

`internal/guard` is the core and depends on no other internal package.
Every adapter depends inward on the interfaces that guard defines, and `cmd/serve` is the only place that knows which concrete adapter is in play.

| Package | Role | Key types |
|---|---|---|
| [cmd/serve/](cmd/serve/) | Composition root, HTTP servers, graceful shutdown, background reaper | `run`, `openDependencies` |
| [internal/guard/](internal/guard/) | Route allowlist, signal collection, policy evaluation, challenge issuance, reverse proxy | `Proxy`, `Signals`, `Decision`, `Outcome` |
| [internal/config/](internal/config/) | Env parsing, JSON policy file overlay, validation, defaults | `Config`, `PolicyFile` |
| [internal/redisstore/](internal/redisstore/) | Sliding-window velocity store in one Lua script | `VelocityStore` |
| [internal/postgres/](internal/postgres/) | Reputation counters, identifier bans, schema migration, retention reaper | `Store`, `Reputation`, `Blocklist` |
| [internal/captcha/](internal/captcha/) | Provider-agnostic siteverify client | `Verifier` |

## The seams

Five interfaces in [types.go](internal/guard/types.go) and [attempts.go](internal/guard/attempts.go) are the entire contract between the pipeline and the outside world.

| Interface | Bundled implementations | Degraded behaviour when absent |
|---|---|---|
| `VelocityStore` | `redisstore.VelocityStore`, `guard.MemoryVelocityStore` | In-memory, limits become per-instance |
| `Blocklist` | `postgres.Blocklist` | No identifier bans |
| `Reputation` | `postgres.Reputation` | Score always 0, ceiling drops to 0.50 |
| `AttemptRecorder` | `postgres.Reputation` | Outcomes are logged, not learned from |
| `Challenger` | `captcha.Verifier` | `CHALLENGE` becomes a dead-end 403 |

There is no `IPIntel` seam.
Datacenter and proxy classification is an edge signal now, read as one optional header in [signals.go](internal/guard/signals.go) rather than a package with a MaxMind database to ship and refresh.

Every dependency is optional.
With no Redis, no Postgres, and no CAPTCHA provider the binary still runs and still enforces the two controls that matter most, default-deny routing and per-instance velocity limits.
Adding a dependency upgrades a control rather than enabling one, which keeps local development and production on the same code path.

Swapping an implementation, for example a reputation service in place of Postgres, is a change in `cmd/serve` only.

## Data plane

The hot path is a single `ServeHTTP` in [proxy.go](internal/guard/proxy.go): match route, collect signals, evaluate, then either proxy or reject.
Checks run cheapest-and-most-certain first, so the only network calls on the critical path are Redis (sub-millisecond, same AZ), an in-process Postgres cache read, and, for grey-zone traffic that survived everything else, one CAPTCHA verification.
There is no IP-reputation lookup and no geo database on the path; the edge already answered that question in a header.

Everything downstream of signal collection sees only `hex(hmac_sha256(pepper, lower(trim(identifier)))[:16])`.
The raw identifier stays inside [signals.go](internal/guard/signals.go) and never reaches a log line, a metric, the outcome channel, or a database row.

All rejections share one response shape, `{"error":"<code>"}`, with the internal reason code logged rather than sent.
No response distinguishes a real Kratos route from a nonexistent one, or an existing account from an unknown one.

## Control plane

Three things run outside the request path.

**Outcome log.** Every decision is pushed to a buffered channel and drained by one goroutine in [serve.go](cmd/serve/serve.go).
The channel is buffered and never blocks the response.

**Attempt writer.** `ModifyResponse` classifies the Kratos response as succeeded, failed, or unknown, and queues an `Attempt`.
A background goroutine in [reputation.go](internal/postgres/reputation.go) applies each as a single upsert and invalidates that identifier's cache entry.
A full queue drops attempts with a warning rather than adding latency to a login.

**Snapshot refresh and retention.** The Postgres identifier blocklist is an in-memory snapshot reloaded every `GUARD_POSTGRES_BLOCKLIST_REFRESH`, so a ban costs nothing per request and takes up to one interval to propagate.
A failed refresh keeps the previous snapshot rather than unbanning everyone.
The retention reaper runs in-process on a ticker, or externally via `-reap-now` when `-reap=false`.

## State

| Store | Holds | Consistency | Loss impact |
|---|---|---|---|
| Redis | Velocity windows, challenge-pass use counters | Shared across instances, atomic per Lua script | Counter reset; async replication means a failover can hand back a partial reset |
| Postgres | `identity_reputation`, `blocked_identifiers` | Snapshot-read for bans, cached reads for scores | Reputation term goes to 0, identifier bans stop applying |
| Process memory | Blocklist snapshot, score cache, in-memory velocity fallback | Per instance | Rebuilt at startup |
| Nothing | Challenge passes | Stateless HMAC bound to IP, flow, and expiry | - |

auth-guard instances are stateless and horizontally scalable.
The only cross-instance coordination is Redis, and the only durable state is Postgres, both optional.

## Configuration layering

```
built-in defaults -> environment -> JSON policy file -> validation
```

[config.go](internal/config/config.go) parses env into `Config`; [policy.go](internal/config/policy.go) overlays an optional versioned JSON file.
The effective policy is logged at startup so what is running is visible without reading the file.

Three deliberate exclusions:

The route allowlist stays compiled into [routes.go](internal/guard/routes.go).
It is the boundary that keeps the Kratos admin API unreachable, and a typo in a config file must not be able to expose it.
Changing which paths exist is a code review and a deploy; tuning how hard they are limited is a config push.

Secrets are env-only.
`GUARD_IDENTIFIER_PEPPER`, `GUARD_POSTGRES_DSN`, and `GUARD_CAPTCHA_SECRET` cannot appear in the policy file, and a file containing `secret` fails to load, so a credential cannot be committed by accident.

Edge-owned controls are not configurable here at all.
There is no knob for blocking a CIDR, weighting an ASN, or capping requests per IP globally, because two places to express the same rule is how the two places drift apart.

## Failure model

`GUARD_FAIL_CLOSED` is one global switch over every dependency error on the request path: signal parsing, blocklist lookups, velocity store errors, CAPTCHA provider errors.
Fail-open, the default, trades security for availability; fail-closed does the reverse.

Reputation is the one exception and does not honour the switch.
A lookup failure scores 0 and the request continues, because a reputation outage should never become a customer-facing outage.

Upstream failures map to `502 upstream_unavailable` and `504 upstream_timeout`, so a Kratos problem is distinguishable from a guard decision in logs while still leaking nothing to the caller.

## Security invariants

These are the properties the design exists to hold.
Changing any of them is an architectural decision, not a refactor.

1. Kratos binds only to a private network; auth-guard is the single ingress.
2. Routing is default-deny and compiled in.
3. Raw identifiers never leave signal collection.
4. The client IP and the bot score come from `GUARD_CLIENT_IP_HEADER` and `GUARD_BOT_SCORE_HEADER`, honoured only when the direct peer is inside `GUARD_TRUSTED_PROXY_CIDRS`. `X-Forwarded-For` is never trusted, because a client can append to it and mint a fresh rate-limit bucket.
5. Inbound `X-Forwarded-*`, `Forwarded`, `X-Real-Ip`, and `X-Guard-*` headers are stripped before forwarding.
6. A challenge pass skips risk scoring only, never the blocklist and never velocity limits.
7. Requests auth-guard rejects itself never reach the learning loop, so a blocked request cannot deepen its own bad reputation.

## Scaling

Run N stateless instances behind an L7 load balancer.
Redis is the shared limiter and must be a single master per region; velocity reads and writes happen inside one Lua script, so replica reads are rejected at startup rather than silently under-counting.

Postgres carries only upserts and cached point reads, no aggregation on the read path and no raw attempt log to prune.
One Redis per region with per-region limits is a valid trade when the cross-region round trip is not worth the shared counter.

## Testing

Unit tests sit next to each package and cover route matching, signal extraction, velocity, challenge minting and parsing, and the proxy pipeline end to end against a stub upstream.
Postgres tests are integration tests behind `make pg-up`, and [scripts/stub-kratos.py](scripts/stub-kratos.py) stands in for Kratos in manual runs.
See [TEST.md](TEST.md).
