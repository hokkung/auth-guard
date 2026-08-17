# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Convention

- DO NOT ADD COMMENT
- Keep answer concise

## Commands

Everything goes through the Makefile (`make help` lists all targets).

```sh
make dev-up                 # redis (docker) + stub kratos (scripts/stub-kratos.py) on :4433
make run                    # run against dev-up deps, generates a throwaway pepper
make run-env ARGS=-reap=false   # run with .env sourced, pass binary flags via ARGS
make dev-down

make test                   # go test ./...
make test-race              # -race -count=1
make cover / cover-html / bench
make test-integration       # spins pg-up, runs ./internal/postgres/... with GUARD_TEST_POSTGRES_DSN
make check                  # verify + vet + lint + test-race + policy-check, run before pushing

make policy-check POLICY=policy.json   # load, validate, print effective policy, exit
make migrate                # apply embedded schema (needs .env)
make demo-up                # docker compose stack + captcha demo page on :8081
```

Single test: `go test ./internal/guard -run TestName -v`.
Postgres tests skip unless `GUARD_TEST_POSTGRES_DSN` is set - use `make test-integration`, not bare `go test`.

## Architecture

Detailed docs already exist and are kept current: [ARCHITECTURE.md](ARCHITECTURE.md) (boundaries, seams, failure model), [FLOW.md](FLOW.md) (per-request check order), [README.md](README.md) (every env var, policy file), [TEST.md](TEST.md) (manual E2E scenarios). Read them before changing behaviour.

Single Go binary that fronts Ory Kratos. Kratos is never publicly reachable; auth-guard is the only ingress. Cloudflare owns traffic-shaped defence (volumetric, per-IP, WAF, bot score, Turnstile widget); auth-guard owns admission decisions that need the request body or Kratos's answer.

`internal/guard` is the core and imports no other internal package. Every adapter (`redisstore`, `postgres`, `captcha`, `config`) depends inward on interfaces guard declares in [types.go](internal/guard/types.go) and [attempts.go](internal/guard/attempts.go): `VelocityStore`, `Blocklist`, `Reputation`, `AttemptRecorder`, `Challenger`. `cmd/serve` is the only place that knows the concrete implementations - swapping one is a change there and nowhere else.

Every dependency is optional. Missing Redis degrades velocity limits to per-instance in-memory; missing Postgres removes bans and pins reputation to 0; missing CAPTCHA turns `CHALLENGE` into a dead-end 403. Adding a dependency upgrades a control rather than enabling one, so local dev and prod run the same code path.

Hot path is one `ServeHTTP` in [proxy.go](internal/guard/proxy.go): match route → collect signals → evaluate → proxy or reject. Checks run cheapest-and-most-certain first; the CAPTCHA network call runs last, only for traffic that survived everything else.

`cmd/serve` runs two listeners (public proxy, loopback admin `/healthz` `/readyz`) plus three background loops: outcome-log drain, attempt writer feeding reputation, and blocklist snapshot refresh + retention reaper. Startup is fail-fast - config, Redis ping, Postgres migrate, and CAPTCHA construction all complete before the listeners bind.

## Invariants

These are design properties, not style preferences. Changing one is an architectural decision.

1. The route allowlist stays compiled into [routes.go](internal/guard/routes.go). It is what keeps the Kratos admin API unreachable; a config typo must not be able to expose it. Routing is default-deny - unlisted paths 404 identically to typos.
2. Raw identifiers never leave [signals.go](internal/guard/signals.go). Everything downstream - logs, metrics, outcome channel, database rows - sees only `hex(hmac_sha256(pepper, lower(trim(id)))[:16])`.
3. Client IP and bot score come from `GUARD_CLIENT_IP_HEADER` / `GUARD_BOT_SCORE_HEADER`, honoured only when the direct peer is inside `GUARD_TRUSTED_PROXY_CIDRS`. `X-Forwarded-For` is never trusted. Inbound `X-Forwarded-*`, `Forwarded`, `X-Real-Ip`, `X-Guard-*` are stripped before forwarding.
4. A valid challenge pass skips risk scoring only - never the blocklist, never velocity.
5. Requests auth-guard rejects itself never reach the learning loop, so a blocked request cannot deepen its own bad reputation.
6. All rejections share `{"error":"<code>"}`; the internal reason is logged, never sent. No response reveals whether an account exists.

## Configuration

Layering: built-in defaults → JSON policy file → environment → validation. Env wins, so a flow limit stays a break-glass lever during an incident.

The policy file holds policy (flow limits, risk thresholds and weights, trusted proxies, edge header names). Env holds infrastructure and secrets. `GUARD_IDENTIFIER_PEPPER`, `GUARD_POSTGRES_DSN`, `GUARD_CAPTCHA_SECRET` cannot appear in the file - a policy file containing `secret` fails to load.

[policy.example.json](policy.example.json) is byte-for-byte equivalent to the built-in defaults and a test asserts it. Changing a default means updating both. Validation rejects unknown fields and unknown flow names; a malformed file is fatal at boot, never a silent fallback.

`GUARD_FAIL_CLOSED` is one global switch over every request-path dependency error. Reputation is the deliberate exception - a lookup failure scores 0 and the request continues.
