# Request flow

Every check auth-guard runs, in the order it runs them.
Source of truth is [ServeHTTP](internal/guard/proxy.go) and [evaluate](internal/guard/proxy.go).

Volumetric limits, IP and ASN blocking, and bot detection happen at the edge before any of this.
See the edge split in [README.md](README.md).

## Full pipeline

```mermaid
flowchart TD
    A[Request] --> B{Route in allowlist?}
    B -->|no| B1[404 not_found]
    B -->|path matches, wrong method| B2[405 method_not_allowed<br/>+ Allow header]
    B -->|yes| C{Method = OPTIONS?}

    C -->|yes| Z[Proxy to Kratos]
    C -->|no| E{Route protected?}

    E -->|no<br/>logout, whoami, schemas| Z
    E -->|yes| F[Collect signals<br/>IP, identifier, bot score, device id]

    F -->|parse error| F1{GUARD_FAIL_CLOSED}
    F1 -->|true| F2[403 request_blocked]
    F1 -->|false| Z

    F --> G{Identifier blocklisted?}
    G -->|yes| G1[403 request_blocked]
    G -->|error| G2{GUARD_FAIL_CLOSED}
    G2 -->|true| G1
    G2 -->|false| H
    G -->|no| H{Per-flow IP velocity}

    H -->|exceeded| H1[429 rate_limited<br/>+ Retry-After]
    H -->|ok| I{Per-flow identifier velocity}

    I -->|exceeded| H1
    I -->|ok| J{CAPTCHA configured?}

    J -->|no| M[Risk score]
    J -->|yes| K{Valid challenge pass?}

    K -->|yes| Z
    K -->|no| L{X-Guard-Captcha present?}

    L -->|no| M
    L -->|yes| L1{Verify with provider}
    L1 -->|solved| L2[Issue pass<br/>cookie + header] --> Z
    L1 -->|rejected| L3[403 challenge_required<br/>+ widget details]
    L1 -->|provider error| L4{GUARD_FAIL_CLOSED}
    L4 -->|true| G1
    L4 -->|false| M

    M --> N{score >= block_at?}
    N -->|yes| N1[403 request_blocked]
    N -->|no| O{score >= challenge_at?}
    O -->|yes| L3
    O -->|no| Z

    Z --> Y[Record attempt<br/>for reputation]
```

## The verifiers

| # | Verifier | Fails with | Where |
|---|---|---|---|
| 1 | Route allowlist | `404 not_found` | [routes.go](internal/guard/routes.go) |
| 2 | Method check | `405 method_not_allowed` | [routes.go](internal/guard/routes.go) |
| 3 | Signal collection | `403` or pass, per fail mode | [signals.go](internal/guard/signals.go) |
| 4 | Identifier blocklist | `403 request_blocked` | [blocklist.go](internal/postgres/blocklist.go) |
| 5 | Per-flow IP velocity | `429 rate_limited` | [velocity.go](internal/guard/velocity.go) |
| 6 | Per-flow identifier velocity | `429 rate_limited` | [velocity.go](internal/guard/velocity.go) |
| 7 | Challenge pass | skips scoring when valid | [challenge.go](internal/guard/challenge.go) |
| 8 | CAPTCHA | `403 challenge_required` | [siteverify.go](internal/captcha/siteverify.go) |
| 9 | Risk score | `403 challenge_required` or `request_blocked` | [proxy.go](internal/guard/proxy.go) |

Order matters.
Cheap and certain checks run first; the expensive network call to the CAPTCHA provider runs last, and only for traffic that already survived everything else.

## 1-2. Route allowlist

```mermaid
flowchart LR
    A[path] --> B[normalise<br/>collapse //, strip trailing /]
    B --> C{longest match<br/>in publicRoutes}
    C -->|none| D[404]
    C -->|found| E{method allowed?}
    E -->|no| F[405 + Allow]
    E -->|OPTIONS| G[always allowed]
    E -->|yes| H[continue]
```

Default deny.
`/admin/*`, `/identities`, `/courier/*`, `/metrics/*`, and `/health/*` are not in the list, so they 404 exactly like a typo would.
Nothing in the response distinguishes a real Kratos route from a nonexistent one.

## 3. Signal collection

```mermaid
flowchart TD
    A[Request] --> B[Client IP]
    A --> C[Identifier]
    A --> D[Bot score]
    A --> E[Device ID]

    B --> B1{Peer in<br/>TRUSTED_PROXY_CIDRS?}
    B1 -->|no| B2[Use TCP peer address]
    B1 -->|yes| B3[Parse CLIENT_IP_HEADER<br/>fall back to peer]

    C --> C1{Content-Type<br/>json or form?}
    C1 -->|no| C2[No identifier]
    C1 -->|yes| C3{Body <= MAX_BODY_BYTES?}
    C3 -->|no| C2
    C3 -->|yes| C4[Parse identifier, email,<br/>traits.email, traits.phone]
    C4 --> C5[lowercase, trim, truncate 320]
    C5 --> C6[HMAC-SHA256 with pepper<br/>-> 16 byte hex key]

    D --> D1{Peer trusted and<br/>BOT_SCORE_HEADER set?}
    D1 -->|no| D2[Term drops out of the score]
    D1 -->|yes| D3[Parse 1..99]
    E --> E1[X-Device-Id header]
```

Both edge headers are honoured only from inside `GUARD_TRUSTED_PROXY_CIDRS`.
`X-Forwarded-For` is never trusted, because a client can append to it.
An untrusted peer that forges a bot score of 99 gets it dropped, not honoured.

Only 1..99 counts, which is the range Cloudflare documents.
A score of 0 means the edge did not evaluate the request, so the term drops out exactly as an absent header does rather than scoring as maximally automated.

The raw identifier never leaves this stage.
Everything downstream, including logs and the reputation store, sees only the HMAC.

## 4. Identifier blocklist

```mermaid
flowchart LR
    A[Signals] --> B[Postgres blocklist<br/>in-memory snapshot]
    B -->|identifier hit| Z[BLOCK]
    B -->|miss| D[continue]
```

The snapshot is refreshed every `BLOCKLIST_REFRESH`, so it costs nothing per request; a new ban takes up to one interval to propagate.
A failed refresh keeps the old snapshot rather than unbanning everyone.

Network and IP bans live at the edge, not here.
Without Postgres there is no blocklist at all.

## 5-6. Velocity

```mermaid
flowchart LR
    A[Request] --> B["vel:ip:flow:IP<br/>sliding window, 1 min"]
    B -->|over limit| X[429 + Retry-After]
    B -->|ok| C["vel:id:flow:HMAC<br/>sliding window, 1 min"]
    C -->|over limit| X
    C -->|ok| D[continue]
```

Both counters live in one Redis Lua script so the check and the increment are atomic across instances.
Without Redis the store is in-memory and limits become per-instance.

The identifier limit is the one the edge cannot replicate: it needs the request body.
The IP limit is kept as an origin-side backstop and overlaps the edge deliberately.

| flow | IP/min | identifier/min |
|---|---|---|
| login | 30 | 10 |
| registration | 10 | 5 |
| recovery | 10 | 3 |
| verification | 20 | 5 |
| settings | 30 | 15 |

## 7-8. Challenge

```mermaid
flowchart TD
    A[Suspicious request] --> B{Pass in cookie<br/>or X-Guard-Pass?}
    B -->|yes| C{HMAC valid?}
    C -->|no| E
    C -->|yes| D{Bound to this<br/>IP and flow? Not expired?}
    D -->|no| E
    D -->|yes| D1{Uses left?<br/>Redis counter}
    D1 -->|no| E
    D1 -->|yes| Z[ALLOW, skip scoring]

    B -->|no| E{X-Guard-Captcha present?}
    E -->|no| F[Fall through to scoring]
    E -->|yes| G[POST secret + response<br/>to provider siteverify]
    G -->|success true| H[Mint pass<br/>set cookie + header] --> Z
    G -->|success false| I[403 challenge_required]
    G -->|config error| J[Error, honour fail mode]
```

The widget itself can be served by the edge; auth-guard only verifies the token.
That is the part the edge cannot decide, because the trigger is identity risk, not traffic shape.

The pass is an HMAC signed with a key derived from `GUARD_IDENTIFIER_PEPPER`.
No session storage, and a pass earned on one flow or IP is useless on another.

A pass skips **risk scoring only**.
It does not skip the blocklist or the velocity limits, so solving a CAPTCHA never buys unlimited attempts.

## 9. Risk score

```mermaid
flowchart LR
    A[score = 0] --> B{Bot score present?}
    B -->|yes| B1["+ (100 - score)/100 x 0.35"]
    B1 --> D
    B -->|no| D{No device ID?}
    D -->|yes| D1[+0.15]
    D1 --> E
    D -->|no| E[+ reputation x 0.50]
    E --> F[clamp 0..1]
    F --> G{>= block_at}
    G -->|yes| G1[BLOCK]
    G -->|no| H{>= challenge_at}
    H -->|yes| H1[CHALLENGE]
    H -->|no| H2[ALLOW]
```

The bot term is continuous, not a threshold: an edge score of 1 contributes 0.3465 and a score of 99 contributes 0.0035.

| flow | challenge_at | block_at |
|---|---|---|
| login | 0.35 | 0.60 |
| registration | 0.30 | 0.55 |
| recovery | 0.30 | 0.50 |
| verification | 0.35 | 0.60 |
| settings | 0.45 | 0.65 |

The ceilings are what set those thresholds.

| available signals | max score | consequence |
|---|---|---|
| bot score + device + reputation | 1.00 | every threshold reachable |
| no bot score header | 0.65 | reachable on reputation 1.0 plus a missing device id |
| no Postgres either | 0.50 | challenge reachable, block is not |

Below Enterprise there is usually no bot score header, so the 0.65 row is the normal case.
The thresholds are deliberately set under it rather than above, which is what would make scoring dead code.

## Learning loop

The only stage that runs after Kratos answers.

```mermaid
flowchart TD
    A[Proxy to Kratos] --> B[ModifyResponse]
    B --> C{Status}
    C -->|400, 401| D[FAILED]
    C -->|2xx| E[SUCCEEDED]
    C -->|3xx + session cookie| E
    C -->|3xx, no session cookie| D
    C -->|5xx or other| F[UNKNOWN, not counted]

    D --> G[Queue attempt]
    E --> G
    G --> H[Background writer]
    H --> I[(identity_reputation<br/>upsert attempts, failures)]
    I --> J[Invalidate score cache]
    J -.next request.-> K[IdentifierScore<br/>= failures / attempts]
    K -.-> L[Feeds the risk score]
```

This is the whole reason auth-guard sits at the origin rather than the edge: it sees Kratos's answer, so it can tell a successful login from a failed one without a webhook.

Requests auth-guard rejected itself never reach this stage, so a blocked request cannot deepen its own bad reputation.

Scores need `REPUTATION_MIN_SAMPLES` attempts before they are non-zero, and a row stops counting once `REPUTATION_WINDOW` passes.

## Responses

| Outcome | Status | Body |
|---|---|---|
| ALLOW | upstream's | upstream's |
| THROTTLE | 429 | `{"error":"rate_limited"}` + `Retry-After` |
| CHALLENGE | 403 | `{"error":"challenge_required"}` + widget details when CAPTCHA is on |
| BLOCK | 403 | `{"error":"request_blocked"}` |
| DENY | 404 / 405 | `{"error":"not_found"}` / `{"error":"method_not_allowed"}` |
| upstream down | 502 / 504 | `{"error":"upstream_unavailable"}` / `{"error":"upstream_timeout"}` |

The internal reason code is logged, never sent.
Nothing in any response reveals whether an account exists.

## Fail modes

```mermaid
flowchart LR
    A[Dependency error] --> B{GUARD_FAIL_CLOSED}
    B -->|false, default| C[Allow through<br/>availability over security]
    B -->|true| D[403 request_blocked<br/>security over availability]
```

Applies to signal parsing, blocklist lookups, velocity store errors, and CAPTCHA provider errors.
Postgres reputation is the exception: a lookup failure scores 0 and the request continues, because a reputation outage should not turn into an outage for customers.
