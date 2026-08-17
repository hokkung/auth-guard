# auth-guard

Risk-protection reverse proxy that sits in front of Ory Kratos (OSS).
Kratos itself is never exposed - only auth-guard binds a public port, and it forwards a fixed allowlist of public self-service endpoints.

## Threat model

Kratos OSS ships two APIs on two ports: the public API (`:4433`) and the admin API (`:4434`).
The admin API has no authentication of its own, and the public API has only coarse built-in rate limiting.
auth-guard closes both gaps:

1. **Default-deny routing.** Anything not in the allowlist in [routes.go](internal/guard/routes.go) returns `404`, including `/admin/*`, `/identities`, `/courier/*`, `/metrics/*`, and `/health/*`. Method is checked per route.
2. **Per-flow velocity limits** keyed on the resolved client IP and on a hashed identifier, evaluated with a Redis sliding window shared across instances.
3. **Risk scoring** for grey-zone traffic (edge bot score, no device ID, identifier reputation) that escalates to challenge or block.

Deploy Kratos on a private network only. auth-guard is the single ingress.

## What lives at the edge instead

auth-guard assumes an L7 edge (Cloudflare or equivalent) in front of it, and assumes the origin is reachable only through that edge - Authenticated Origin Pulls, a `cloudflared` Tunnel, or a firewall pinned to the edge's published ranges.

Deliberately **not** in this codebase, because the edge does it better:

| Control | Where it lives |
|---|---|
| Volumetric and L3/L4 DDoS | Edge |
| Global per-IP rate limiting | Edge rate-limiting rules |
| IP, ASN, and country blocking | Edge IP access rules / WAF |
| Datacenter, VPN, and proxy detection | Edge bot management, consumed here as one header |
| TLS and browser fingerprinting | Edge bot management |
| CAPTCHA widget delivery | Edge (Turnstile), verified here |

What is left is the part an edge cannot do, because it needs the request body and the upstream verdict: per-identifier velocity, identity reputation learned from Kratos responses, durable identifier bans, and the compiled route allowlist.

If the origin is **not** locked to the edge, an attacker who finds the origin IP bypasses every control in the table above. Lock it before relying on this split.

## Layout

| Path | Purpose |
|---|---|
| [cmd/serve/](cmd/serve/) | Process wiring, HTTP servers, graceful shutdown |
| [internal/guard/](internal/guard/) | Route allowlist, signal collection, policy evaluation, reverse proxy |
| [internal/redisstore/](internal/redisstore/) | Redis sliding-window velocity store |
| [internal/postgres/](internal/postgres/) | Reputation scoring and durable bans |
| [internal/captcha/](internal/captcha/) | Provider-agnostic CAPTCHA verification |
| [internal/config/](internal/config/) | Environment configuration and per-flow policy overrides |

## Request pipeline

```
route allowlist -> signal collection -> blocklist
  -> IP velocity -> identifier velocity -> risk score -> action
```

[FLOW.md](FLOW.md) has the full diagram of every verifier, in order, including the challenge and reputation paths.

Actions: `ALLOW` proxies to Kratos, `THROTTLE` returns `429` with `Retry-After`, `CHALLENGE` and `BLOCK` return `403`.
All rejections share one response shape (`{"error":"<code>"}`) so nothing about account existence leaks.
The internal reason code is logged, never sent.

## Client IP resolution

The client IP comes from `GUARD_CLIENT_IP_HEADER` (default `Cf-Connecting-Ip`), and only when the direct peer is inside `GUARD_TRUSTED_PROXY_CIDRS`.
`X-Forwarded-For` is never trusted: it is a client-appendable list, so honouring it would let a caller mint a fresh rate-limit bucket per request.
All inbound `X-Forwarded-*`, `Forwarded`, `X-Real-Ip`, and `X-Guard-*` headers are stripped before forwarding.

Set `GUARD_TRUSTED_PROXY_CIDRS` to the edge's ranges plus any internal ingress in the path.
If it is empty, the header is ignored entirely and only the TCP peer address is used.
If it is set but the header is missing or unparseable, auth-guard falls back to the peer, which is the edge - every client then shares one velocity bucket, so watch for that in the logs after a topology change.

`GUARD_BOT_SCORE_HEADER` (default `Cf-Bot-Management-Score`) is read under the same trust gate, for the same reason: an unguarded score header would let a bot declare itself human.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `GUARD_KRATOS_PUBLIC_URL` | - | Required. Private Kratos public API, e.g. `http://kratos:4433` |
| `GUARD_IDENTIFIER_PEPPER` | - | Required, >= 32 bytes. HMAC key for identifier hashing; must be stable across instances and restarts |
| `GUARD_POLICY_FILE` | - | Optional path to a JSON policy file, see below. Absent means built-in defaults |
| `GUARD_LISTEN_ADDR` | `:8080` | Public listener |
| `GUARD_ADMIN_ADDR` | `127.0.0.1:9090` | Health endpoints, keep off the public interface |
| `GUARD_REDIS_ADDR` | - | Standalone Redis. Empty and no sentinels falls back to an in-memory store with per-instance limits only |
| `GUARD_REDIS_SENTINEL_ADDRS` | - | Comma-separated sentinel addresses. Mutually exclusive with `GUARD_REDIS_ADDR` |
| `GUARD_REDIS_MASTER_NAME` | - | Required when sentinels are set |
| `GUARD_REDIS_SENTINEL_USERNAME` / `GUARD_REDIS_SENTINEL_PASSWORD` | - | Sentinel ACL, separate from the data-node credentials |
| `GUARD_REDIS_ROUTE_BY_LATENCY` | `false` | Picks the lowest-latency sentinel for discovery |
| `GUARD_REDIS_USERNAME` / `GUARD_REDIS_PASSWORD` / `GUARD_REDIS_DB` / `GUARD_REDIS_KEY_PREFIX` | - / - / `0` / `authguard:` | |
| `GUARD_TRUSTED_PROXY_CIDRS` | - | Comma-separated CIDRs or bare IPs allowed to declare the client IP and bot score. The edge's ranges plus any internal ingress |
| `GUARD_CLIENT_IP_HEADER` | `Cf-Connecting-Ip` | Where the real client IP comes from. Required when trusted proxies are set |
| `GUARD_BOT_SCORE_HEADER` | `Cf-Bot-Management-Score` | Optional. Edge bot score, 1 (bot) to 99 (human). Absent means the bot term drops out of the score |
| `GUARD_IPV6_KEY_BITS` | `64` | Prefix width used to group IPv6 addresses for velocity keys and challenge passes |
| `GUARD_MAX_BODY_BYTES` | `262144` | Identifier-parsing cap; larger bodies stream through unparsed |
| `GUARD_FAIL_CLOSED` | `false` | When a dependency errors: `true` rejects, `false` allows |
| `GUARD_UPSTREAM_TIMEOUT` | `10s` | Per-request deadline for the whole pipeline plus upstream call |
| `GUARD_READ_TIMEOUT` / `GUARD_WRITE_TIMEOUT` / `GUARD_IDLE_TIMEOUT` / `GUARD_SHUTDOWN_TIMEOUT` | `15s` / `30s` / `60s` / `15s` | |
| `GUARD_LOG_LEVEL` | `info` | |

Per-flow overrides use `GUARD_FLOW_<FLOW>_<SETTING>` where flow is `LOGIN`, `REGISTRATION`, `RECOVERY`, `VERIFICATION`, or `SETTINGS`, and setting is `IP_PER_MIN`, `IDENTIFIER_PER_MIN`, `CHALLENGE_AT`, `BLOCK_AT`, or `THROTTLE_BACKOFF`.
Example: `GUARD_FLOW_LOGIN_IP_PER_MIN=15`.

Risk weights use `GUARD_RISK_<SIGNAL>` where signal is `BOT_SCORE`, `NO_DEVICE_ID`, or `REPUTATION`.

Env binding is declarative via struct tags on `Config` using [caarlos0/env](https://github.com/caarlos0/env).
An unset **or empty** variable counts as not set, so an accidentally blank `GUARD_TRUSTED_PROXY_CIDRS` cannot silently widen who may declare a client IP.
Defaults live in `Defaults()` in [config.go](internal/config/config.go).

## Policy file

Protection rules can live in a JSON file instead of thirty-odd environment variables.
Point `GUARD_POLICY_FILE` at it.
Everything in the file is reviewable in git and diffable in a pull request, which is what you want for the numbers that decide whether a customer gets blocked.

```sh
GUARD_POLICY_FILE=/etc/auth-guard/policy.json
```

See [policy.example.json](policy.example.json), which is byte-for-byte equivalent to the built-in defaults and is asserted as such by a test.

The split is deliberate.
The file holds **policy**: flow limits, risk thresholds, risk weights, trusted proxies, and edge header names.
The environment holds **infrastructure and secrets**: the Kratos URL, Redis credentials, the identifier pepper, listener addresses, and timeouts.
Secrets stay in your secret manager and never enter a file that gets committed.

Precedence is defaults, then file, then environment.
Environment variables still win, so `GUARD_FLOW_LOGIN_IP_PER_MIN=5` remains a break-glass lever during an incident without editing and redeploying the file.

Loading happens once at startup.
A malformed file is a fatal error, not a silent fallback to defaults.
Validation rejects unknown fields and unknown flow names, so `"lgoin"` or `"ip_per_minute"` fails the boot rather than silently doing nothing.

```sh
make policy-check POLICY=policy.json
```

That loads and validates the config, prints the effective policy, and exits, which is what you want in CI before a config change reaches production.
The same check runs at every startup and logs one `flow policy` line per flow, so the effective numbers are always visible in the logs rather than inferred.

Omitted fields keep their built-in default, so a file can be a three-line override rather than a full copy.

```json
{
  "version": 1,
  "flows": {
    "recovery": {"identifier_per_min": 2}
  }
}
```

The route allowlist deliberately stays compiled into [routes.go](internal/guard/routes.go).
It is the security boundary that keeps the Kratos admin API unreachable, and a typo in a config file should not be able to expose it.
Changing which paths exist is a code review and a deploy; tuning how hard they are rate limited is a config push.

## CAPTCHA challenge

Without a challenge provider, a `CHALLENGE` decision is a dead end: the user gets a 403 and has no way to prove they are human.
Configure a provider and the same decision becomes recoverable.

```sh
GUARD_CAPTCHA_PROVIDER=turnstile
GUARD_CAPTCHA_SITE_KEY=0x4AAA...      # public, sent to the browser
GUARD_CAPTCHA_SECRET=0x4AAA...        # secret, never in the policy file
```

`turnstile`, `hcaptcha`, and `recaptcha` are recognised and their verify URLs are built in.
Anything else works too if you set `GUARD_CAPTCHA_VERIFY_URL`, as long as it speaks the standard `secret` + `response` form post and answers with `{"success": bool}`.

The secret is env-only.
`"secret"` is not a valid key in the policy file and a file containing it fails to load, so a credential cannot be committed by accident.

### Frontend contract

A challenged request returns `403` with a body the frontend can act on.

```json
{
  "error": "challenge_required",
  "challenge": {
    "type": "captcha",
    "provider": "turnstile",
    "site_key": "0x4AAA...",
    "header": "X-Guard-Captcha"
  }
}
```

Render the widget with `site_key`, then retry the identical request with the provider's token in the header named by `header`.

```sh
curl -X POST https://auth.example.com/self-service/login \
  -H 'Content-Type: application/json' \
  -H 'X-Guard-Captcha: <token from the widget>' \
  -d '{"identifier":"user@example.com","password":"..."}'
```

auth-guard verifies the token with the provider, forwards the request to Kratos, and returns a pass in both a cookie and the `X-Guard-Pass` header.
Browsers get the cookie automatically; native and mobile clients should read the header and send it back as `X-Guard-Pass` on later requests.
Either way, subsequent requests skip the risk score until the pass expires.

### The pass

The pass is an HMAC signed with a key derived from `GUARD_IDENTIFIER_PEPPER`, so there is no new secret to manage and no server-side session to store.
It is bound to the client IP and the flow it was issued for, so a pass earned on `login` does nothing on `recovery`, and one earned from one address is useless from another.

| Variable | Default | Notes |
|---|---|---|
| `GUARD_CAPTCHA_PASS_TTL` | `10m` | How long one solve is honoured |
| `GUARD_CAPTCHA_PASS_MAX_USES` | `20` | Requests per pass, counted in Redis. Stops one solve from unlocking a flood |
| `GUARD_CAPTCHA_COOKIE_NAME` | `guard_pass` | |
| `GUARD_CAPTCHA_COOKIE_SECURE` | `true` | Set `false` only for local HTTP testing |
| `GUARD_CAPTCHA_TIMEOUT` | `5s` | Deadline for the provider verification call |

A pass only skips **risk scoring**.
It does not skip the blocklist and it does not skip velocity limits, so solving a CAPTCHA never buys unlimited attempts.
That ordering is deliberate: rate limits are the defence that still works when the scoring is wrong.

If the provider is unreachable, `GUARD_FAIL_CLOSED` decides.
Fail-open falls back to normal risk scoring, which means a suspicious request is still challenged, it simply cannot be solved until the provider recovers.
Fail-closed rejects outright.

A provider response of `invalid-input-secret` or `bad-request` is treated as an error rather than a failed solve, so a misconfigured secret shows up as a loud failure instead of silently challenging every real customer forever.

## Reputation and durable bans

Postgres is optional.
Without it, `Reputation` stays at zero, the `GUARD_RISK_REPUTATION` weight contributes nothing, and there is no way to ban an identifier.

```sh
GUARD_POSTGRES_DSN=postgres://authguard:...@db:5432/authguard?sslmode=require
```

The schema is embedded in the binary and applied at startup inside a transaction, tracked in a `schema_version` table.
Migrations run out of band (`auth-guard -migrate`, typically a CI job or an init container). Serving instances default to `GUARD_POSTGRES_MIGRATE=false` and refuse to start if the database is behind the binary.

### How reputation is learned

auth-guard sees every Kratos response, so it can tell whether an attempt worked without a webhook.

| | success | failure |
|---|---|---|
| browser flow | `303` plus a `ory_kratos_session` cookie | `303` or `200` with no session cookie |
| API or SPA flow | `2xx` | `400` or `401` |

Anything else, including `5xx`, is not counted.
Requests auth-guard rejects itself are never counted either - they never reached Kratos, so there is no credential verdict to record.

Counts live in `identity_reputation`, one row per hashed identifier, incremented with a single upsert.
There is no aggregation query on the read path, and no raw attempt log to prune.

A row stops scoring as soon as its window passes - the read simply ignores it, so nothing needs to run for an identifier to be forgiven.
Deleting the row is separate housekeeping, handled by an in-process reaper every `GUARD_POSTGRES_REAP_INTERVAL`, so there is no external cron to set up.
Retention is clamped up to the reputation window, so a row can never be deleted while it is still scoring.
The window is tumbling: once a row is older than `GUARD_POSTGRES_REPUTATION_WINDOW` the next attempt resets it rather than decaying gradually.

`IdentifierScore` returns `failures / attempts`, or `0` while the row is below `GUARD_POSTGRES_REPUTATION_MIN_SAMPLES`.
That floor is what stops a customer who mistyped their password twice from carrying a reputation of 1.0.

Writes are queued and applied on a background goroutine, so Postgres latency never lands in the login path.
If the queue fills, attempts are dropped with a warning rather than blocking the response.
Reads are cached in process for `GUARD_POSTGRES_REPUTATION_CACHE_TTL` and invalidated as soon as that identifier records another attempt.

### Bans

`blocked_identifiers` is read into memory and refreshed every `GUARD_POSTGRES_BLOCKLIST_REFRESH`, so the blocklist costs nothing per request.
A ban therefore takes up to one refresh interval to propagate, and a failed refresh keeps the previous snapshot rather than unbanning everybody.
The table honours `expires_at`, so temporary bans expire on their own.

Network and IP bans are not here - they belong at the edge, where the traffic can be dropped before it costs the origin anything.

```sql
insert into blocked_identifiers (identifier_key, reason, note, expires_at)
values ('<hmac hex>', 'fraud', 'ticket-4821', now() + interval '7 days');
```

Identifiers are stored as the HMAC of the email, never the address itself, so the ban list holds no PII.
Compute the key the same way [signals.go](internal/guard/signals.go) does: `hex(hmac_sha256(pepper, lower(trim(email)))[:16])`.

| Variable | Default | Notes |
|---|---|---|
| `GUARD_POSTGRES_DSN` | - | Empty disables Postgres entirely |
| `GUARD_POSTGRES_MAX_CONNS` / `GUARD_POSTGRES_MIN_CONNS` | `10` / - | Pool bounds |
| `GUARD_POSTGRES_CONNECT_TIMEOUT` | `5s` | |
| `GUARD_POSTGRES_MIGRATE` | `false` | Apply pending migrations at startup. Leave off in production and run `-migrate` as a deploy step |
| `GUARD_POSTGRES_REPUTATION_WINDOW` | `1h` | How long failures are remembered |
| `GUARD_POSTGRES_REPUTATION_MIN_SAMPLES` | `5` | Attempts required before a score is non-zero |
| `GUARD_POSTGRES_REPUTATION_CACHE_TTL` | `10s` | In-process read cache |
| `GUARD_POSTGRES_RETENTION` | `720h` | Rows past this age are deleted. Clamped up to the reputation window |
| `GUARD_POSTGRES_REAP_INTERVAL` | `1h` | How often the reaper runs |
| `GUARD_POSTGRES_BLOCKLIST_REFRESH` | `30s` | How often bans are reloaded |

The tuning knobs also live in the policy file under `reputation`; the DSN is env-only.

### What this is and is not

Reputation catches the slow attack: one password per account per minute, spread across a botnet, under every rate limit.
Each individual request looks fine, but the target accumulates failures, and the next attempt arrives already suspicious.

It does not catch spraying *across* accounts, where no single identifier accumulates anything.
It also scores an account for what was done *to* it, so a customer whose address appears in a breach dump will pick up friction they did not earn.
The minimum-sample floor and the window are what keep that proportionate.

```sh
make pg-up
make test-integration
```

### Redis Sentinel

```sh
GUARD_REDIS_SENTINEL_ADDRS=sentinel-a:26379,sentinel-b:26379,sentinel-c:26379
GUARD_REDIS_MASTER_NAME=authguard-master
GUARD_REDIS_PASSWORD=...
GUARD_REDIS_SENTINEL_PASSWORD=...
```

Velocity counters read and write the same keys atomically inside a Lua script, so every command must hit the master.
Replica reads are rejected at startup rather than silently under-counting; `GUARD_REDIS_ROUTE_BY_LATENCY` only affects which sentinel is asked for the master address.

During a failover, in-flight `Allow` calls fail. That is a store error, so `GUARD_FAIL_CLOSED` decides whether requests are rejected or allowed through for the few seconds the promotion takes.
Counters written to the old master but not yet replicated are lost - Redis replication is asynchronous, so a failover can hand an attacker a partial limit reset.
Size the failover window accordingly, or run one Redis per region and accept per-region limits.

## Run

```sh
GUARD_KRATOS_PUBLIC_URL=http://localhost:4433 \
GUARD_IDENTIFIER_PEPPER=$(openssl rand -hex 32) \
GUARD_REDIS_ADDR=localhost:6379 \
GUARD_TRUSTED_PROXY_CIDRS=10.0.0.0/8 \
go run ./cmd/serve
```

```sh
go test ./...
```

## Extension points

`Blocklist`, `Reputation`, `AttemptRecorder`, `Challenger`, and `VelocityStore` in [types.go](internal/guard/types.go) are the seams.
Every one is optional and swapping an implementation is a change in [cmd/serve/](cmd/serve/) only, never in the pipeline.

The `Outcomes` channel carries every decision for the async reputation loop.
It never carries the raw identifier - only the HMAC key - so the feed can be persisted without storing PII.
