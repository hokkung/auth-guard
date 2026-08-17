package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type upstreamSpy struct {
	hits    int
	lastXFF string
	lastURI string
	body    string
}

func newUpstream(t *testing.T, spy *upstreamSpy) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spy.hits++
		spy.lastXFF = r.Header.Get("X-Forwarded-For")
		spy.lastURI = r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		spy.body = string(b)
		w.Header().Set("Server", "Ory Kratos")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"kratos":"handled"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func do(p *Proxy, r *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, r)
	return rec.Result()
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return body["error"]
}

func TestAdminAndUnlistedPathsAreDenied(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{KratosPublicURL: up.URL})

	for _, path := range []string{
		"/admin/identities",
		"/identities",
		"/admin/recovery/code",
		"/metrics/prometheus",
		"/health/ready",
		"/courier/messages",
		"/",
	} {
		resp := do(p, httptest.NewRequest(http.MethodGet, path, nil))
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, resp.StatusCode)
		}
		if code := errorCode(t, resp); code != "not_found" {
			t.Errorf("%s: error = %q", path, code)
		}
	}
	if spy.hits != 0 {
		t.Fatalf("upstream received %d requests, want 0", spy.hits)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{KratosPublicURL: up.URL})

	resp := do(p, httptest.NewRequest(http.MethodDelete, "/self-service/login", nil))
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); !strings.Contains(allow, http.MethodPost) {
		t.Fatalf("Allow header = %q", allow)
	}
	if spy.hits != 0 {
		t.Fatal("upstream must not be reached")
	}
}

func TestAllowedRequestReachesUpstreamWithSanitizedHeaders(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	body := `{"identifier":"user@example.com","password":"x"}`
	r := httptest.NewRequest(http.MethodPost, "/self-service/login?flow=abc", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.RemoteAddr = "203.0.113.9:5555"

	resp := do(p, r)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if spy.hits != 1 {
		t.Fatalf("upstream hits = %d", spy.hits)
	}
	if spy.lastXFF != "203.0.113.9" {
		t.Fatalf("upstream saw X-Forwarded-For %q, want the real peer only", spy.lastXFF)
	}
	if spy.body != body {
		t.Fatalf("upstream body = %q", spy.body)
	}
	if spy.lastURI != "/self-service/login?flow=abc" {
		t.Fatalf("upstream URI = %q", spy.lastURI)
	}
	if resp.Header.Get("Server") != "" {
		t.Fatalf("upstream Server header leaked: %q", resp.Header.Get("Server"))
	}
}

func TestIdentifierVelocityThrottles(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Policies: map[FlowType]FlowPolicy{FlowLogin: {
			ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 1000, IdentifierPerMin: 2, ThrottleBackoff: 30 * time.Second,
		}},
	})

	newReq := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"victim@example.com"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.9:1000"
		return r
	}

	for i := range 2 {
		if resp := do(p, newReq()); resp.StatusCode != http.StatusOK {
			t.Fatalf("attempt %d: status = %d", i, resp.StatusCode)
		}
	}
	resp := do(p, newReq())
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header")
	}
	if code := errorCode(t, resp); code != "rate_limited" {
		t.Fatalf("error = %q", code)
	}
	if spy.hits != 2 {
		t.Fatalf("upstream hits = %d, want 2", spy.hits)
	}
}

func TestSpoofedForwardingHeadersCannotEvadeIPVelocity(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 2, IdentifierPerMin: 1000}},
	})

	statuses := make([]int, 0, 4)
	for i := range 4 {
		forged := netip.AddrFrom4([4]byte{1, 1, 1, byte(i)}).String()
		r := httptest.NewRequest(http.MethodGet, "/self-service/login/browser", nil)
		r.RemoteAddr = "203.0.113.9:1000"
		r.Header.Set("X-Forwarded-For", forged)
		r.Header.Set(DefaultClientIPHeader, forged)
		statuses = append(statuses, do(p, r).StatusCode)
	}
	if statuses[2] != http.StatusTooManyRequests || statuses[3] != http.StatusTooManyRequests {
		t.Fatalf("statuses = %v, want the 3rd and 4th throttled", statuses)
	}
}

func TestBlocklistBlocks(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	bl := ipBlocklist(netip.MustParsePrefix("203.0.113.0/24"))
	p := testProxy(t, Options{KratosPublicURL: up.URL, Blocklist: bl})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.9:1000"

	resp := do(p, r)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if code := errorCode(t, resp); code != "request_blocked" {
		t.Fatalf("error = %q", code)
	}
	if spy.hits != 0 {
		t.Fatal("blocked request reached upstream")
	}
}

func TestBlocklistErrorFailClosed(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{KratosPublicURL: up.URL, Blocklist: errBlocklist{}, FailClosed: true})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	if resp := do(p, r); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if spy.hits != 0 {
		t.Fatal("fail-closed must not forward")
	}
}

func TestBlocklistErrorFailOpen(t *testing.T) {
	spy := &upstreamSpy{}
	up := newUpstream(t, spy)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Blocklist:       errBlocklist{},
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	if resp := do(p, r); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if spy.hits != 1 {
		t.Fatalf("upstream hits = %d", spy.hits)
	}
}

func TestEdgeBotScoreChallengesAndBlocks(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		BotScoreHeader:  DefaultBotScoreHeader,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0.30, BlockAt: 0.45, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	send := func(botScore, deviceID string) *http.Response {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "10.0.0.7:1000"
		r.Header.Set(DefaultClientIPHeader, "45.1.2.3")
		r.Header.Set(DefaultBotScoreHeader, botScore)
		if deviceID != "" {
			r.Header.Set("X-Device-Id", deviceID)
		}
		return do(p, r)
	}

	// score 1 => 0.3465 bot + 0.15 no device = 0.4965, over block_at.
	if resp := send("1", ""); resp.StatusCode != http.StatusForbidden || errorCode(t, resp) != "request_blocked" {
		t.Fatalf("definite bot: status = %d, want a block", resp.StatusCode)
	}
	// score 1 with a device id => 0.3465, between the thresholds.
	resp := send("1", "dev-1")
	if resp.StatusCode != http.StatusForbidden || errorCode(t, resp) != "challenge_required" {
		t.Fatalf("bot with a device id: status = %d, want a challenge", resp.StatusCode)
	}
	// score 99 with a device id => 0.0035, clean.
	if resp := send("99", "dev-1"); resp.StatusCode != http.StatusOK {
		t.Fatalf("human score: status = %d, want 200", resp.StatusCode)
	}
}

func TestForgedBotScoreFromUntrustedPeerIsIgnored(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	outcomes := make(chan Outcome, 4)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		BotScoreHeader:  DefaultBotScoreHeader,
		Outcomes:        outcomes,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.9:1000"
	r.Header.Set(DefaultBotScoreHeader, "99")
	do(p, r)

	select {
	case o := <-outcomes:
		if o.Signals.BotScored {
			t.Fatalf("bot score %d honoured from an untrusted peer", o.Signals.BotScore)
		}
	default:
		t.Fatal("no outcome emitted")
	}
}

func TestUpstreamFailureReturnsUniformError(t *testing.T) {
	p := testProxy(t, Options{
		KratosPublicURL: "http://127.0.0.1:1",
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})
	r := httptest.NewRequest(http.MethodGet, "/self-service/login/browser", nil)
	resp := do(p, r)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if code := errorCode(t, resp); code != "upstream_unavailable" {
		t.Fatalf("error = %q", code)
	}
}

func TestNewValidatesOptions(t *testing.T) {
	cases := []Options{
		{},
		{KratosPublicURL: "http://x", Velocity: nil},
		{KratosPublicURL: "ftp://x", Velocity: NewMemoryVelocityStore()},
		{KratosPublicURL: "/no-host", Velocity: NewMemoryVelocityStore()},
	}
	for i, opts := range cases {
		if _, err := New(opts); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

func TestOutcomesNeverCarryRawIdentifier(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	outcomes := make(chan Outcome, 4)
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Outcomes:        outcomes,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"user@example.com"}`))
	r.Header.Set("Content-Type", "application/json")
	do(p, r)

	select {
	case o := <-outcomes:
		if o.Signals.Identifier != "" {
			t.Fatalf("outcome leaked raw identifier %q", o.Signals.Identifier)
		}
		if o.Signals.IdentifierKey == "" {
			t.Fatal("outcome missing hashed identifier key")
		}
	default:
		t.Fatal("no outcome emitted")
	}
}

type errBlocklist struct{}

func (errBlocklist) Contains(context.Context, Signals) (bool, string, error) {
	return false, "", errors.New("boom")
}

type ipBlocklist netip.Prefix

func (b ipBlocklist) Contains(_ context.Context, s Signals) (bool, string, error) {
	if netip.Prefix(b).Contains(s.IP) {
		return true, "ip_blocklisted", nil
	}
	return false, "", nil
}
