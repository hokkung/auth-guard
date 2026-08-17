# Manual test guide

curl-based smoke tests for every protection rule in the pipeline.
Each section states what is being tested, the command, and the expected result.

## Setup

A stub upstream stands in for Kratos so nothing else needs to run.
It echoes back the headers auth-guard forwarded, which is what the header-stripping tests assert on.

```sh
python3 - <<'PY' &
import json, http.server
class H(http.server.BaseHTTPRequestHandler):
    def respond(self):
        body = json.dumps({"upstream": "ok", "path": self.path,
                           "headers": dict(self.headers)}, indent=2).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = do_DELETE = do_OPTIONS = respond
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 4433), H).serve_forever()
PY
echo $! > /tmp/stub-kratos.pid
```

Redis is optional.
Without it auth-guard falls back to an in-memory store and every limit below still applies, just per-instance.

```sh
docker run -d --name authguard-redis -p 6379:6379 redis:7-alpine
```

Start auth-guard.
`127.0.0.1/32` is trusted, which is what lets the tests below stand in for Cloudflare and set `Cf-Connecting-Ip` and `Cf-Bot-Management-Score` by hand.
In production those two headers come from the edge and nothing else may set them.

```sh
GUARD_KRATOS_PUBLIC_URL=http://127.0.0.1:4433 \
GUARD_IDENTIFIER_PEPPER=$(openssl rand -hex 32) \
GUARD_REDIS_ADDR=127.0.0.1:6379 \
GUARD_TRUSTED_PROXY_CIDRS=127.0.0.1/32 \
GUARD_LOG_LEVEL=debug \
go run ./cmd/serve
```

IP blocking, per-IP volumetric limits, and bot detection are not tested here because they are not in this codebase.
They live at the edge. See the edge split in [README.md](README.md).

Shared shell setup for the tests below.

```sh
GUARD=http://127.0.0.1:8080
ADMIN=http://127.0.0.1:9090
```

Between rate-limit sections either wait 60s for the window to roll or flush the counters.

```sh
redis-cli --scan --pattern 'authguard:*' | xargs -r redis-cli del
```

## 1. Health endpoints

The admin listener is separate from the public one and must not be reachable from outside.

```sh
curl -s $ADMIN/healthz
curl -s $ADMIN/readyz
```

Expect `ok` and `ready`.

```sh
curl -s -o /dev/null -w '%{http_code}\n' $GUARD/healthz
```

Expect `404`.
Health is not on the public port.

## 2. Route allowlist

Allowlisted routes proxy through to the upstream.

```sh
curl -s $GUARD/self-service/login/browser
curl -s $GUARD/sessions/whoami
curl -s $GUARD/schemas/default
curl -s $GUARD/.well-known/ory/webauthn.js
```

Expect the stub's JSON body each time.

Everything else is denied, including all of the Kratos admin surface.

```sh
for p in /admin/identities /identities /courier/messages /metrics/prometheus \
         /health/alive /health/ready /admin /random ; do
  printf '%-28s %s\n' "$p" "$(curl -s -o /dev/null -w '%{http_code}' $GUARD$p)"
done
```

Expect `404` on every line.

```sh
curl -s $GUARD/identities
```

Expect `{"error":"not_found"}`.
The body is identical to any other unknown path, so nothing reveals that `/identities` is a real Kratos route.

## 3. Path normalisation

Duplicate slashes and trailing slashes must not slip past the allowlist or mint a second cache entry.

```sh
curl -s -o /dev/null -w 'double-slash  %{http_code}\n' $GUARD//self-service//login//browser
curl -s -o /dev/null -w 'trailing      %{http_code}\n' $GUARD/self-service/login/browser/
```

Expect `200` on both, matched to the same route.

```sh
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is $GUARD/self-service/../admin/identities
```

Expect `404`.

## 4. Method enforcement

Each route pins its methods.
A wrong method on a real path returns `405` with an `Allow` header, not `404`.

```sh
curl -s -i -X POST $GUARD/self-service/login/browser | head -n 12
```

Expect `405`, `Allow: GET, OPTIONS`, body `{"error":"method_not_allowed"}`.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE $GUARD/self-service/login
curl -s -o /dev/null -w '%{http_code}\n' -X PUT $GUARD/self-service/registration
```

Expect `405` on both.

`OPTIONS` is always allowed and forwarded straight to the upstream so CORS preflight works.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X OPTIONS $GUARD/self-service/login
```

Expect `200`.

## 5. Client IP resolution

The client IP comes from `Cf-Connecting-Ip`, and only from a trusted peer.
Verify by checking what the upstream actually received, since auth-guard rewrites `X-Forwarded-For` to the IP it resolved.

```sh
curl -s -H 'Cf-Connecting-Ip: 1.2.3.4' $GUARD/self-service/login/browser | grep -i x-forwarded-for
```

Since the loopback peer is trusted here, expect `"X-Forwarded-For": "1.2.3.4"`.
Restart with `GUARD_TRUSTED_PROXY_CIDRS=` empty and repeat: it should come back as `127.0.0.1`.

`X-Forwarded-For` is never trusted, because a client can append to it and mint a fresh rate-limit bucket per request.

```sh
curl -s -H 'X-Forwarded-For: 9.9.9.9, 5.5.5.5' $GUARD/self-service/login/browser | grep -i x-forwarded-for
```

Expect `127.0.0.1`, the peer, with nothing from the inbound header surviving.

A missing or unparseable edge header falls back to the peer rather than failing the request.

```sh
curl -s -H 'Cf-Connecting-Ip: not-an-ip' $GUARD/self-service/login/browser | grep -i x-forwarded-for
```

Expect `127.0.0.1`.
Behind a real edge this is the failure to watch for: every client collapses into one velocity bucket, so a burst of `ip_velocity` throttles right after a topology change means this header stopped arriving.

## 6. Header stripping

Inbound spoofing headers are dropped before forwarding so the upstream cannot be lied to.

```sh
curl -s $GUARD/self-service/login/browser \
  -H 'X-Real-Ip: 6.6.6.6' \
  -H 'Forwarded: for=6.6.6.6' \
  -H 'X-Guard-Decision: ALLOW' \
  -H 'X-Guard-Score: 0' \
  -H 'X-Guard-Identifier-Key: deadbeef' \
  | grep -iE 'x-real-ip|forwarded|x-guard'
```

Expect only the `X-Forwarded-For`, `X-Forwarded-Host`, and `X-Forwarded-Proto` that auth-guard set itself.
No `X-Real-Ip`, no bare `Forwarded`, no `X-Guard-*`.

Upstream fingerprinting headers are stripped from the response.

```sh
curl -s -D - -o /dev/null $GUARD/self-service/login/browser | grep -iE 'server|x-powered-by'
```

Expect no match.

## 7. Identifier ban

Needs Postgres, since the blocklist is a table now. `make pg-up` then restart auth-guard with `GUARD_POSTGRES_DSN` and `GUARD_POSTGRES_MIGRATE=true`.

Bans are keyed on the HMAC, not the address, so the ban list holds no PII.
Send one request to get the key into the log, then ban it.

```sh
curl -s -o /dev/null -X POST $GUARD/self-service/login \
  -H 'Cf-Connecting-Ip: 198.51.100.7' -H 'Content-Type: application/json' \
  -d '{"identifier":"blocked@example.com","password":"x"}'
# copy identifier_key from the log line, then:
psql "$GUARD_POSTGRES_DSN" -c \
  "insert into blocked_identifiers (identifier_key, reason) values ('<key>', 'manual-test')"
```

Wait one `GUARD_POSTGRES_BLOCKLIST_REFRESH` (30s by default) for the snapshot to reload, then repeat the request.

Expect `403` and `{"error":"request_blocked"}`.
The server log shows `reason=identifier_blocklisted:manual-test`, but the response body does not.

IP and CIDR bans are not here; block those at the edge, where the traffic never reaches the origin.

## 8. Per-flow IP velocity

Login allows 30 requests per minute per IP.
Request 31 is throttled.

```sh
for i in $(seq 1 32); do
  printf '%2d %s\n' $i "$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Cf-Connecting-Ip: 192.0.2.10' \
    -H 'X-Device-Id: dev-ip-test' \
    $GUARD/self-service/login/browser)"
done
```

Expect `200` for 1-30, then `429`.

Confirm the `Retry-After` header is present and sane.

```sh
curl -s -D - -o /dev/null -H 'Cf-Connecting-Ip: 192.0.2.10' \
  $GUARD/self-service/login/browser | grep -i retry-after
```

Expect a value between 1 and 60.

Registration is tighter at 10 per minute.

```sh
for i in $(seq 1 12); do
  printf '%2d %s\n' $i "$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'Cf-Connecting-Ip: 192.0.2.11' $GUARD/self-service/registration/browser)"
done
```

Expect `200` for 1-10, then `429`.

## 9. Per-flow identifier velocity

Recovery allows 3 requests per minute per email address.
This is the anti-mailbomb rule.
Each request comes from a different IP to prove the limit follows the identifier, not the network.

```sh
for i in 1 2 3 4 5; do
  printf '%d %s\n' $i "$(curl -s -o /dev/null -w '%{http_code}' \
    -X POST $GUARD/self-service/recovery \
    -H "Cf-Connecting-Ip: 192.0.2.$((100+i))" \
    -H 'Content-Type: application/json' \
    -H 'X-Device-Id: dev-recovery' \
    -d '{"email":"victim@example.com"}')"
done
```

Expect `200` for 1-3, then `429`.
Five different IPs, one victim, still capped.

A different email from the same IPs is unaffected.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/recovery \
  -H 'Cf-Connecting-Ip: 192.0.2.101' \
  -H 'Content-Type: application/json' \
  -H 'X-Device-Id: dev-recovery' \
  -d '{"email":"other@example.com"}'
```

Expect `200`.

## 10. Identifier extraction

The identifier is read from four JSON shapes and from form encoding.
Each command below should produce a distinct `identifier_key` in the server log.

```sh
post() { curl -s -o /dev/null -X POST $GUARD/self-service/login \
  -H 'Cf-Connecting-Ip: 192.0.2.60' -H "Content-Type: $1" -d "$2"; }

post application/json '{"identifier":"a@example.com","password":"x"}'
post application/json '{"email":"b@example.com"}'
post application/json '{"traits":{"email":"c@example.com"}}'
post application/json '{"traits":{"phone":"+66900000000"}}'
post application/x-www-form-urlencoded 'identifier=d@example.com&password=x'
post application/x-www-form-urlencoded 'traits.email=e@example.com'
```

Case and whitespace are normalised, so these two share a bucket.

```sh
post application/json '{"identifier":"CASE@Example.COM"}'
post application/json '{"identifier":"  case@example.com  "}'
```

Expect the same `identifier_key` in both log lines.

The key is an HMAC, never the raw address.

```sh
# in the auth-guard log output
# "identifier_key":"9f2c..."   <- 32 hex chars, no email anywhere
```

An unparseable content type is skipped rather than rejected, and the request still proxies.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/login \
  -H 'Content-Type: text/plain' -d 'identifier=f@example.com'
```

Expect `200` with an empty `identifier_key` in the log.

## 11. Body size cap

Bodies over `GUARD_MAX_BODY_BYTES` are streamed through unparsed rather than buffered.
The request is not rejected, it simply loses identifier-level protection.

```sh
python3 -c "import json;print(json.dumps({'identifier':'big@example.com','pad':'x'*300000}))" > /tmp/big.json
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/login \
  -H 'Content-Type: application/json' --data-binary @/tmp/big.json
```

Expect `200` and an empty `identifier_key` in the log.

The outer `MaxBytesHandler` cap is 8 MiB.

```sh
head -c 9000000 /dev/zero | tr '\0' 'a' > /tmp/huge.bin
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/login \
  -H 'Content-Type: application/json' --data-binary @/tmp/huge.bin
```

Expect a non-200.

## 12. Risk scoring

Three terms, all additive: the edge bot score contributes `(100 - score)/100 x 0.35`, a missing device ID `+0.15`, and identifier reputation `x 0.50`.
Registration challenges at 0.30 and blocks at 0.55.
Reputation needs Postgres, so without it the ceiling here is 0.50.

Clean request from a human-scored client, with a device ID, scores 0.0035.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/registration \
  -H 'Cf-Connecting-Ip: 192.0.2.70' \
  -H 'Cf-Bot-Management-Score: 99' \
  -H 'X-Device-Id: dev-clean' \
  -H 'Content-Type: application/json' -d '{"traits":{"email":"clean@example.com"}}'
```

Expect `200`, log `score=0.0035`.

No device ID on its own is 0.15, still under the 0.30 threshold.
One weak signal must not be enough to add friction.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/registration \
  -H 'Cf-Connecting-Ip: 192.0.2.71' \
  -H 'Cf-Bot-Management-Score: 99' \
  -H 'Content-Type: application/json' -d '{"traits":{"email":"bare@example.com"}}'
```

Expect `200`, log `score=0.1535`.

A bot-scored client with a device ID contributes 0.3465, over challenge but under block.

```sh
curl -s -i -X POST $GUARD/self-service/registration \
  -H 'Cf-Connecting-Ip: 203.0.113.9' \
  -H 'Cf-Bot-Management-Score: 1' \
  -H 'X-Device-Id: dev-bot' \
  -H 'Content-Type: application/json' -d '{"traits":{"email":"bot@example.com"}}' | head -n 8
```

Expect `403` and `{"error":"challenge_required"}`, log `score=0.3465 reason=risk_challenge`.

Drop the device ID and the same client reaches 0.4965, which is the ceiling without Postgres.

```sh
curl -s -i -X POST $GUARD/self-service/registration \
  -H 'Cf-Connecting-Ip: 203.0.113.10' \
  -H 'Cf-Bot-Management-Score: 1' \
  -H 'Content-Type: application/json' -d '{"traits":{"email":"botbare@example.com"}}' | head -n 8
```

Expect `403` and `{"error":"challenge_required"}`, log `score=0.4965`.

Still a challenge, not a block, and that is not a rounding accident.
Bot score plus a missing device ID caps at 0.50, and the lowest `block_at` is recovery's 0.50, so nothing reaches a block without reputation.
Traffic shape alone challenges; only identity evidence blocks.
To exercise `reason=risk_block`, add Postgres and let an identifier accumulate failures, or lower a `block_at` for the run:

```sh
GUARD_FLOW_REGISTRATION_BLOCK_AT=0.45   # then repeat the request above
```

With no bot score header at all the term drops out entirely rather than defaulting to anything.
This is the normal state below Cloudflare Enterprise.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST $GUARD/self-service/registration \
  -H 'Cf-Connecting-Ip: 192.0.2.72' \
  -H 'Content-Type: application/json' -d '{"traits":{"email":"noscore@example.com"}}'
```

Expect `200`, log `score=0.15 bot_scored=false`.
Nothing can be blocked by score alone in this configuration unless Postgres is supplying reputation.

## 13. CAPTCHA challenge

This section needs a second stub standing in for the CAPTCHA provider's siteverify endpoint.
It accepts the literal token `good` and rejects everything else.

```sh
python3 - <<'PY' &
import json, http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        ok = 'response=good' in self.rfile.read(n).decode()
        out = json.dumps({"success": ok,
                          "error-codes": [] if ok else ["invalid-input-response"]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 4455), H).serve_forever()
PY
echo $! > /tmp/stub-siteverify.pid
```

Restart auth-guard with the challenge configured.
`cookie_secure` is off because this test runs over plain HTTP.

```sh
GUARD_KRATOS_PUBLIC_URL=http://127.0.0.1:4433 \
GUARD_IDENTIFIER_PEPPER=$(openssl rand -hex 32) \
GUARD_TRUSTED_PROXY_CIDRS=127.0.0.1/32 \
GUARD_FLOW_LOGIN_CHALLENGE_AT=0.3 \
GUARD_CAPTCHA_PROVIDER=turnstile \
GUARD_CAPTCHA_SITE_KEY=0xSITEKEY \
GUARD_CAPTCHA_SECRET=0xSECRET \
GUARD_CAPTCHA_VERIFY_URL=http://127.0.0.1:4455/siteverify \
GUARD_CAPTCHA_PASS_MAX_USES=3 \
GUARD_CAPTCHA_COOKIE_SECURE=false \
go run ./cmd/serve
```

```sh
REQ=(-s -X POST $GUARD/self-service/login
     -H 'Cf-Connecting-Ip: 203.0.113.5'
     -H 'Cf-Bot-Management-Score: 1'
     -H 'Content-Type: application/json'
     -d '{"identifier":"a@b.com"}')
```

A challenged request now returns something the frontend can act on rather than a dead 403.

```sh
curl "${REQ[@]}"
```

Expect `403` with the widget details, including the site key and the header to retry with.

```json
{"error":"challenge_required","challenge":{"type":"captcha","provider":"turnstile","site_key":"0xSITEKEY","header":"X-Guard-Captcha"}}
```

A wrong token is challenged again rather than blocked, so a user who fails once can retry.

```sh
curl -o /dev/null -w '%{http_code}\n' "${REQ[@]}" -H 'X-Guard-Captcha: bad'
```

Expect `403`.

A valid token proxies the request and issues a pass in both a cookie and a header.

```sh
curl -D /tmp/pass.txt -o /dev/null -w '%{http_code}\n' "${REQ[@]}" -H 'X-Guard-Captcha: good'
grep -iE 'x-guard-pass|set-cookie' /tmp/pass.txt
```

Expect `200`, a `Set-Cookie: guard_pass=...; HttpOnly; SameSite=Lax`, and a matching `X-Guard-Pass`.

The pass then skips the risk score without another CAPTCHA.

```sh
PASS=$(grep -i '^x-guard-pass' /tmp/pass.txt | tr -d '\r' | cut -d' ' -f2)
curl -o /dev/null -w '%{http_code}\n' "${REQ[@]}" -H "X-Guard-Pass: $PASS"
```

Expect `200`.

The pass is capped at `GUARD_CAPTCHA_PASS_MAX_USES`, so one solve cannot unlock a flood.

```sh
for i in 1 2 3; do
  curl -o /dev/null -w "use$i %{http_code}\n" "${REQ[@]}" -H "X-Guard-Pass: $PASS"
done
```

Expect the counter to run out and the last request to return `403`.

A tampered pass is rejected, since it is HMAC signed.

```sh
curl -o /dev/null -w '%{http_code}\n' "${REQ[@]}" -H "X-Guard-Pass: ${PASS%?}X"
```

Expect `403`.

A pass is bound to the IP and flow it was issued for.

```sh
curl -o /dev/null -w 'other ip   %{http_code}\n' "${REQ[@]/203.0.113.5/203.0.113.99}" -H "X-Guard-Pass: $PASS"
curl -o /dev/null -w 'other flow %{http_code}\n' -s -X POST $GUARD/self-service/recovery \
  -H 'Cf-Connecting-Ip: 203.0.113.5' -H 'Cf-Bot-Management-Score: 1' \
  -H 'Content-Type: application/json' \
  -H "X-Guard-Pass: $PASS" -d '{"email":"a@b.com"}'
```

Expect `403` on both.

The challenge headers must never reach Kratos.

```sh
curl -s "${REQ[@]}" -H 'X-Guard-Captcha: good' | grep -iE 'x-guard-captcha|x-guard-pass'
```

Expect no match in the echoed upstream headers.

Solving a CAPTCHA does not buy unlimited attempts - velocity limits still apply.

```sh
for i in $(seq 1 35); do
  curl -o /dev/null -w '%{http_code}\n' "${REQ[@]}" -H 'X-Guard-Captcha: good'
done | sort | uniq -c
```

Expect a mix of `200` and `429` once the 30/min login IP limit is crossed.

Teardown for this section:

```sh
kill "$(cat /tmp/stub-siteverify.pid)" 2>/dev/null
rm -f /tmp/stub-siteverify.pid /tmp/pass.txt
```

## 14. Unprotected routes skip scoring

Logout, whoami, and schemas carry no flow policy, so they are proxied without signal collection or scoring.
Volumetric protection for them lives at the edge.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'Cf-Connecting-Ip: 203.0.113.11' \
  -H 'Cf-Bot-Management-Score: 1' $GUARD/sessions/whoami
curl -s -o /dev/null -w '%{http_code}\n' -H 'Cf-Connecting-Ip: 203.0.113.11' \
  -H 'Cf-Bot-Management-Score: 1' $GUARD/self-service/logout/browser
```

Expect `200` on both despite the bot score.

## 15. Forged edge headers from an untrusted peer

This is the one that matters: if either edge header were honoured unconditionally, a caller could hand itself a fresh IP bucket and a human bot score.

Restart with `GUARD_TRUSTED_PROXY_CIDRS=` empty, so loopback is no longer a trusted proxy.

```sh
curl -s -X POST $GUARD/self-service/login \
  -H 'Cf-Connecting-Ip: 9.9.9.9' \
  -H 'Cf-Bot-Management-Score: 99' \
  -H 'Content-Type: application/json' -d '{"identifier":"forged@example.com"}' \
  | grep -i x-forwarded-for
```

Expect the upstream to see `127.0.0.1`, and the auth-guard log line to carry `bot_scored=false` with `bot_score=0`.
Both forged values dropped, and the request scored on real signals only.

## 16. Response hygiene

Every rejection carries the same shape and the same cache and sniffing headers.

```sh
curl -s -D - -o /dev/null $GUARD/identities | grep -iE 'content-type|cache-control|x-content-type-options'
```

Expect `application/json; charset=utf-8`, `no-store`, `nosniff`.

The four rejection bodies are the only ones a client ever sees.

```sh
curl -s $GUARD/identities                        # {"error":"not_found"}
curl -s -X POST $GUARD/self-service/login/browser # {"error":"method_not_allowed"}
```

No internal reason code, stack trace, or upstream detail appears in any of them.

## 17. Upstream failure handling

Kill the stub and confirm auth-guard degrades cleanly instead of hanging or leaking the error.

```sh
kill "$(cat /tmp/stub-kratos.pid)"
curl -s -i $GUARD/self-service/login/browser | head -n 8
```

Expect `502` and `{"error":"upstream_unavailable"}`.

## 18. Dependency failure mode

Default is fail-open, so a Redis outage lets traffic through unfiltered rather than locking customers out.

```sh
docker stop authguard-redis
curl -s -o /dev/null -w '%{http_code}\n' $GUARD/self-service/login/browser
```

Expect `200`, with a `velocity store error` warning in the log.

Restart with `GUARD_FAIL_CLOSED=true` and repeat.

```sh
curl -s -i $GUARD/self-service/login/browser | head -n 8
```

Expect `403` and `{"error":"request_blocked"}`.

```sh
docker start authguard-redis
```

## 19. Pepper stability

The identifier pepper must be stable across restarts or every per-email bucket resets on deploy.
Run twice with the same pepper and confirm the logged `identifier_key` matches.

```sh
curl -s -o /dev/null -X POST $GUARD/self-service/login \
  -H 'Cf-Connecting-Ip: 192.0.2.90' \
  -H 'Content-Type: application/json' -d '{"identifier":"pepper@example.com"}'
# restart auth-guard with the same GUARD_IDENTIFIER_PEPPER, then repeat
```

Expect an identical `identifier_key` in both log lines.
A different pepper produces a different key, which is the reset-on-rotate behaviour to watch for.

## Teardown

```sh
kill "$(cat /tmp/stub-kratos.pid)" 2>/dev/null
docker rm -f authguard-redis
rm -f /tmp/big.json /tmp/huge.bin /tmp/stub-kratos.pid
```

## Unit tests

```sh
go test ./...
```
