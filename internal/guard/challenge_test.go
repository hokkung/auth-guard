package guard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type scriptedChallenger struct {
	ok     bool
	err    error
	calls  int
	lastIP netip.Addr
	token  string
}

func (c *scriptedChallenger) Verify(_ context.Context, token string, ip netip.Addr) (bool, error) {
	c.calls++
	c.lastIP = ip
	c.token = token
	return c.ok, c.err
}

func challengeProxy(t *testing.T, up string, ch Challenger, opts ...func(*Options)) *Proxy {
	t.Helper()
	o := Options{
		KratosPublicURL: up,
		Challenger:      ch,
		Challenge: ChallengeConfig{
			Provider: "turnstile",
			SiteKey:  "site-key-123",
			PassTTL:  10 * time.Minute,
		},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		BotScoreHeader: DefaultBotScoreHeader,
		Policies:       map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0.3, BlockAt: 0.95, IPPerMin: 100, IdentifierPerMin: 100}},
	}
	for _, f := range opts {
		f(&o)
	}
	return testProxy(t, o)
}

func suspiciousRequest() *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"user@example.com"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "192.0.2.10:1000"
	r.Header.Set(DefaultClientIPHeader, "45.1.2.3")
	r.Header.Set(DefaultBotScoreHeader, "3")
	return r
}

func decodeChallenge(t *testing.T, resp *http.Response) challengeResponse {
	t.Helper()
	var out challengeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode challenge body: %v", err)
	}
	return out
}

func TestChallengeResponseCarriesWidgetDetails(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := challengeProxy(t, up.URL, &scriptedChallenger{})

	resp := do(p, suspiciousRequest())
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	body := decodeChallenge(t, resp)
	if body.Error != "challenge_required" {
		t.Errorf("error = %q", body.Error)
	}
	if body.Challenge.Type != "captcha" || body.Challenge.Provider != "turnstile" {
		t.Errorf("challenge = %+v", body.Challenge)
	}
	if body.Challenge.SiteKey != "site-key-123" {
		t.Errorf("site_key = %q, the frontend cannot render the widget without it", body.Challenge.SiteKey)
	}
	if body.Challenge.Header != CaptchaHeader {
		t.Errorf("header = %q, want the retry header name", body.Challenge.Header)
	}
	if spy.hits != 0 {
		t.Fatal("challenged request reached upstream")
	}
}

func TestChallengeResponseStaysPlainWithoutAChallenger(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		BotScoreHeader:  DefaultBotScoreHeader,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0.3, BlockAt: 0.95, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	resp := do(p, suspiciousRequest())
	if code := errorCode(t, resp); code != "challenge_required" {
		t.Fatalf("error = %q", code)
	}
}

func TestSolvedCaptchaForwardsAndIssuesPass(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	ch := &scriptedChallenger{ok: true}
	p := challengeProxy(t, up.URL, ch)

	r := suspiciousRequest()
	r.Header.Set(CaptchaHeader, "provider-token")
	resp := do(p, r)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if spy.hits != 1 {
		t.Fatalf("upstream hits = %d", spy.hits)
	}
	if ch.calls != 1 || ch.token != "provider-token" {
		t.Fatalf("challenger calls = %d, token = %q", ch.calls, ch.token)
	}
	if ch.lastIP.String() != "45.1.2.3" {
		t.Errorf("challenger saw ip %q, want the resolved client ip", ch.lastIP)
	}
	if resp.Header.Get(PassHeader) == "" {
		t.Error("missing pass header for API clients")
	}

	var pass *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == defaultPassCookie {
			pass = c
		}
	}
	if pass == nil {
		t.Fatal("missing pass cookie")
	}
	if !pass.HttpOnly {
		t.Error("pass cookie must be HttpOnly")
	}
	if pass.SameSite != http.SameSiteLaxMode {
		t.Error("pass cookie must set SameSite")
	}
	if pass.Value != resp.Header.Get(PassHeader) {
		t.Error("cookie and header pass values disagree")
	}
}

func TestCaptchaHeaderNeverReachesUpstream(t *testing.T) {
	var seen string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(CaptchaHeader) + r.Header.Get(PassHeader)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)

	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true})
	r := suspiciousRequest()
	r.Header.Set(CaptchaHeader, "provider-token")
	r.Header.Set(PassHeader, "forged")
	do(p, r)

	if seen != "" {
		t.Fatalf("upstream saw challenge headers: %q", seen)
	}
}

func TestPassSkipsScoringOnLaterRequests(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	ch := &scriptedChallenger{ok: true}
	p := challengeProxy(t, up.URL, ch)

	first := suspiciousRequest()
	first.Header.Set(CaptchaHeader, "provider-token")
	pass := do(p, first).Header.Get(PassHeader)
	if pass == "" {
		t.Fatal("no pass issued")
	}

	second := suspiciousRequest()
	second.AddCookie(&http.Cookie{Name: defaultPassCookie, Value: pass})
	if resp := do(p, second); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the pass to skip the score gate", resp.StatusCode)
	}
	if ch.calls != 1 {
		t.Fatalf("challenger calls = %d, want the pass to avoid a second verification", ch.calls)
	}
	if spy.hits != 2 {
		t.Fatalf("upstream hits = %d, want 2", spy.hits)
	}
}

func TestPassViaHeaderIsAccepted(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true})

	first := suspiciousRequest()
	first.Header.Set(CaptchaHeader, "provider-token")
	pass := do(p, first).Header.Get(PassHeader)

	second := suspiciousRequest()
	second.Header.Set(PassHeader, pass)
	if resp := do(p, second); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want the header pass accepted", resp.StatusCode)
	}
}

func TestRejectedCaptchaChallengesAgain(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: false})

	r := suspiciousRequest()
	r.Header.Set(CaptchaHeader, "wrong-token")
	resp := do(p, r)

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if body := decodeChallenge(t, resp); body.Error != "challenge_required" {
		t.Fatalf("error = %q", body.Error)
	}
	if spy.hits != 0 {
		t.Fatal("rejected captcha reached upstream")
	}
}

func TestCaptchaProviderErrorRespectsFailMode(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failClosed bool
		wantCode   string
	}{
		{"fail open falls back to scoring", false, "challenge_required"},
		{"fail closed blocks outright", true, "request_blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spy := &upstreamSpy{}
			up := newUpstream(t, spy)
			ch := &scriptedChallenger{err: errors.New("provider down")}
			p := challengeProxy(t, up.URL, ch, func(o *Options) { o.FailClosed = tc.failClosed })

			r := suspiciousRequest()
			r.Header.Set(CaptchaHeader, "provider-token")
			resp := do(p, r)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
			if got := decodeChallenge(t, resp).Error; got != tc.wantCode {
				t.Fatalf("error = %q, want %q", got, tc.wantCode)
			}
			if spy.hits != 0 {
				t.Fatal("upstream must not be reached when the provider errors")
			}
		})
	}
}

func TestForgedAndStalePassesAreRejected(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true})

	valid := Signals{FlowType: FlowLogin, IP: netip.MustParseAddr("45.1.2.3")}
	now := time.Now()
	good, err := p.mintPass(valid, now)
	if err != nil {
		t.Fatalf("mintPass: %v", err)
	}
	if _, ok := p.parsePass(good, valid, now); !ok {
		t.Fatal("freshly minted pass rejected")
	}

	payload, sig, _ := strings.Cut(good, ".")
	cases := map[string]struct {
		token string
		sig   Signals
		at    time.Time
	}{
		"tampered signature": {payload + "." + strings.Repeat("A", len(sig)), valid, now},
		"tampered payload":   {strings.Repeat("A", len(payload)) + "." + sig, valid, now},
		"no separator":       {payload + sig, valid, now},
		"empty":              {"", valid, now},
		"different flow":     {good, Signals{FlowType: FlowRecovery, IP: valid.IP}, now},
		"different ip":       {good, Signals{FlowType: FlowLogin, IP: netip.MustParseAddr("45.9.9.9")}, now},
		"expired":            {good, valid, now.Add(11 * time.Minute)},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := p.parsePass(tc.token, tc.sig, tc.at); ok {
				t.Fatal("invalid pass accepted")
			}
		})
	}
}

func TestPassFromAnotherPepperIsRejected(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	mint := challengeProxy(t, up.URL, &scriptedChallenger{ok: true}, func(o *Options) {
		o.IdentifierPepper = []byte(strings.Repeat("a", 32))
	})
	verify := challengeProxy(t, up.URL, &scriptedChallenger{ok: true}, func(o *Options) {
		o.IdentifierPepper = []byte(strings.Repeat("b", 32))
	})

	s := Signals{FlowType: FlowLogin, IP: netip.MustParseAddr("45.1.2.3")}
	token, err := mint.mintPass(s, time.Now())
	if err != nil {
		t.Fatalf("mintPass: %v", err)
	}
	if _, ok := verify.parsePass(token, s, time.Now()); ok {
		t.Fatal("a pass signed with a different pepper was accepted")
	}
}

func TestPassUsesAreCapped(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	ch := &scriptedChallenger{ok: true}
	p := challengeProxy(t, up.URL, ch, func(o *Options) { o.Challenge.PassMaxUses = 2 })

	first := suspiciousRequest()
	first.Header.Set(CaptchaHeader, "provider-token")
	pass := do(p, first).Header.Get(PassHeader)

	statuses := make([]int, 0, 3)
	for range 3 {
		r := suspiciousRequest()
		r.Header.Set(PassHeader, pass)
		statuses = append(statuses, do(p, r).StatusCode)
	}
	if statuses[0] != http.StatusOK || statuses[1] != http.StatusOK {
		t.Fatalf("statuses = %v, want the first two uses accepted", statuses)
	}
	if statuses[2] != http.StatusForbidden {
		t.Fatalf("statuses = %v, want the third use to exhaust the pass", statuses)
	}
}

func TestPassDoesNotBypassVelocityLimits(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true}, func(o *Options) {
		o.Policies = map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0.3, BlockAt: 0.95, IPPerMin: 2, IdentifierPerMin: 100}}
	})

	first := suspiciousRequest()
	first.Header.Set(CaptchaHeader, "provider-token")
	pass := do(p, first).Header.Get(PassHeader)

	last := 0
	for range 3 {
		r := suspiciousRequest()
		r.Header.Set(PassHeader, pass)
		last = do(p, r).StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want a solved captcha to still be rate limited", last)
	}
}

func TestBlocklistStillWinsOverAPass(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	bl := ipBlocklist(netip.MustParsePrefix("45.0.0.0/8"))
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true}, func(o *Options) { o.Blocklist = bl })

	r := suspiciousRequest()
	r.Header.Set(CaptchaHeader, "provider-token")
	resp := do(p, r)

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if code := errorCode(t, resp); code != "request_blocked" {
		t.Fatalf("error = %q, a blocklisted IP must not be solvable with a captcha", code)
	}
	if spy.hits != 0 {
		t.Fatal("blocklisted request reached upstream")
	}
}

func TestChallengePassSurvivesIPv6RotationInsideThePrefix(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := challengeProxy(t, up.URL, &scriptedChallenger{ok: true}, func(o *Options) {
		o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		o.Policies = map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0, BlockAt: 1, IPPerMin: 100}}
	})

	solve := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.c"}`))
	solve.Header.Set("Content-Type", "application/json")
	solve.RemoteAddr = "10.0.0.7:1234"
	solve.Header.Set(DefaultClientIPHeader, "2001:db8:1:2::1")
	solve.Header.Set(CaptchaHeader, "provider-token")

	pass := do(p, solve).Header.Get(PassHeader)
	if pass == "" {
		t.Fatal("no pass issued after solving the captcha")
	}

	// Same /64, new address, as privacy addressing rotates mid-session.
	reuse := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.c"}`))
	reuse.Header.Set("Content-Type", "application/json")
	reuse.RemoteAddr = "10.0.0.7:1234"
	reuse.Header.Set(DefaultClientIPHeader, "2001:db8:1:2::abcd")
	reuse.Header.Set(PassHeader, pass)
	if got := do(p, reuse).StatusCode; got != http.StatusOK {
		t.Fatalf("pass reuse from the same /64 = %d, want 200", got)
	}

	// Different /64 must not be able to ride a stolen pass.
	stolen := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.c"}`))
	stolen.Header.Set("Content-Type", "application/json")
	stolen.RemoteAddr = "10.0.0.7:1234"
	stolen.Header.Set(DefaultClientIPHeader, "2001:db8:9:9::1")
	stolen.Header.Set(PassHeader, pass)
	if got := do(p, stolen).StatusCode; got == http.StatusOK {
		t.Fatal("a pass minted for one /64 was accepted from another")
	}
}
