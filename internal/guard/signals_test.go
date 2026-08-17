package guard

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func testProxy(t *testing.T, opts Options) *Proxy {
	t.Helper()
	if opts.KratosPublicURL == "" {
		opts.KratosPublicURL = "http://kratos.internal:4433"
	}
	if opts.Velocity == nil {
		opts.Velocity = NewMemoryVelocityStore()
	}
	if len(opts.IdentifierPepper) == 0 {
		opts.IdentifierPepper = []byte("test-pepper-that-is-long-enough!!")
	}
	p, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

func TestClientIPIgnoresForwardingHeadersFromUntrustedPeer(t *testing.T) {
	p := testProxy(t, Options{})
	r := httptest.NewRequest(http.MethodPost, "/self-service/login", nil)
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	r.Header.Set(DefaultClientIPHeader, "1.2.3.4")

	if got := p.clientIP(r); got.String() != "203.0.113.9" {
		t.Fatalf("clientIP = %s, want the untrusted peer address", got)
	}
}

func TestClientIPUsesEdgeHeaderFromTrustedProxy(t *testing.T) {
	p := testProxy(t, Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	r := httptest.NewRequest(http.MethodPost, "/self-service/login", nil)
	r.RemoteAddr = "10.0.0.7:1234"
	r.Header.Set(DefaultClientIPHeader, "198.51.100.5")
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 10.0.0.7")

	if got := p.clientIP(r); got.String() != "198.51.100.5" {
		t.Fatalf("clientIP = %s, want the edge header, not X-Forwarded-For", got)
	}
}

func TestClientIPFallsBackToPeerWithoutAUsableEdgeHeader(t *testing.T) {
	p := testProxy(t, Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	for _, value := range []string{"", "not-an-ip", "198.51.100.5, 1.1.1.1"} {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login", nil)
		r.RemoteAddr = "10.0.0.7:1234"
		r.Header.Set(DefaultClientIPHeader, value)

		if got := p.clientIP(r); got.String() != "10.0.0.7" {
			t.Errorf("clientIP with %q = %s, want the peer address", value, got)
		}
	}
}

func TestBotScoreOnlyHonoursTheDocumentedRange(t *testing.T) {
	p := testProxy(t, Options{
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		BotScoreHeader: DefaultBotScoreHeader,
	})
	send := func(value string) (int, bool) {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login", nil)
		r.RemoteAddr = "10.0.0.7:1234"
		r.Header.Set(DefaultBotScoreHeader, value)
		return p.botScore(r)
	}

	for _, value := range []string{"0", "100", "-1", "", "abc", "1.5"} {
		if score, scored := send(value); scored {
			t.Errorf("botScore(%q) = %d, true, want the term to drop out rather than score an unevaluated request", value, score)
		}
	}
	for _, value := range []string{"1", "29", "30", "99"} {
		if _, scored := send(value); !scored {
			t.Errorf("botScore(%q) not honoured, want it inside the 1..99 range", value)
		}
	}
}

func TestReadIdentifierRestoresBody(t *testing.T) {
	p := testProxy(t, Options{})
	body := `{"identifier":"  USER@Example.com ","method":"password"}`
	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")

	got, err := p.readIdentifier(r)
	if err != nil {
		t.Fatalf("readIdentifier: %v", err)
	}
	if normalizeIdentifier(got) != "user@example.com" {
		t.Fatalf("identifier = %q", normalizeIdentifier(got))
	}
	forwarded, _ := io.ReadAll(r.Body)
	if string(forwarded) != body {
		t.Fatalf("body not restored: %q", forwarded)
	}
	if r.ContentLength != int64(len(body)) {
		t.Fatalf("ContentLength = %d, want %d", r.ContentLength, len(body))
	}
}

func TestReadIdentifierOversizeBodyStillForwards(t *testing.T) {
	p := testProxy(t, Options{MaxBodyBytes: 16})
	body := `{"identifier":"user@example.com","padding":"aaaaaaaaaaaaaaaaaaaaaaaa"}`
	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")

	got, err := p.readIdentifier(r)
	if err != nil || got != "" {
		t.Fatalf("got %q err %v, want empty identifier and no error", got, err)
	}
	forwarded, _ := io.ReadAll(r.Body)
	if string(forwarded) != body {
		t.Fatalf("oversize body must pass through intact, got %q", forwarded)
	}
}

func TestReadIdentifierFormEncoded(t *testing.T) {
	p := testProxy(t, Options{})
	r := httptest.NewRequest(http.MethodPost, "/self-service/registration", strings.NewReader("traits.email=a%40b.co&method=password"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	got, err := p.readIdentifier(r)
	if err != nil || got != "a@b.co" {
		t.Fatalf("got %q err %v", got, err)
	}
}

func TestReadIdentifierSkipsUnknownContentType(t *testing.T) {
	p := testProxy(t, Options{})
	r := httptest.NewRequest(http.MethodPost, "/self-service/settings", strings.NewReader("binary-blob"))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=x")

	got, err := p.readIdentifier(r)
	if err != nil || got != "" {
		t.Fatalf("got %q err %v", got, err)
	}
	forwarded, _ := io.ReadAll(r.Body)
	if string(forwarded) != "binary-blob" {
		t.Fatalf("body altered: %q", forwarded)
	}
}

func TestIdentifierKeyIsStableAndHashed(t *testing.T) {
	p := testProxy(t, Options{})
	k1 := p.identifierKey("user@example.com")
	k2 := p.identifierKey("user@example.com")
	if k1 == "" || k1 != k2 {
		t.Fatalf("key unstable: %q vs %q", k1, k2)
	}
	if strings.Contains(k1, "user") || strings.Contains(k1, "@") {
		t.Fatalf("key leaks identifier: %q", k1)
	}
	if p.identifierKey("") != "" {
		t.Fatal("empty identifier must produce empty key")
	}
}

func TestIPKeyGroupsIPv6ByPrefix(t *testing.T) {
	p := testProxy(t, Options{})

	cases := []struct {
		ip   string
		want string
	}{
		{"203.0.113.9", "203.0.113.9"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
		{"2001:db8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"},
		{"2001:db8:1:3::1", "2001:db8:1:3::/64"},
	}
	for _, c := range cases {
		if got := p.ipKey(netip.MustParseAddr(c.ip)); got != c.want {
			t.Errorf("ipKey(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
	if got := p.ipKey(netip.Addr{}); got != "" {
		t.Errorf("ipKey(invalid) = %q, want empty", got)
	}
}

func TestIPKeyHonoursConfiguredPrefixWidth(t *testing.T) {
	p := testProxy(t, Options{IPv6KeyBits: 56})
	if got := p.ipKey(netip.MustParseAddr("2001:db8:1:2::1")); got != "2001:db8:1::/56" {
		t.Fatalf("ipKey = %q, want a /56 group", got)
	}
}

func TestIPv6RotationInsideAPrefixCannotOutrunTheIPLimit(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {IPPerMin: 3, ChallengeAt: 1, BlockAt: 1}},
	})

	// Every request is a fresh address out of the same /64, the way a real
	// attacker with one allocation would rotate.
	addrs := []string{
		"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2::3",
		"2001:db8:1:2::4", "2001:db8:1:2::5",
	}
	var throttled int
	for _, a := range addrs {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login",
			strings.NewReader(`{"identifier":""}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "10.0.0.7:1234"
		r.Header.Set(DefaultClientIPHeader, a)
		if do(p, r).StatusCode == http.StatusTooManyRequests {
			throttled++
		}
	}
	if throttled != len(addrs)-3 {
		t.Fatalf("throttled %d of %d, want the limit to apply across the whole /64", throttled, len(addrs))
	}
}

func TestSeparateIPv6PrefixesGetSeparateBudgets(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		TrustedProxies:  []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {IPPerMin: 1, ChallengeAt: 1, BlockAt: 1}},
	})

	send := func(addr string) int {
		r := httptest.NewRequest(http.MethodPost, "/self-service/login",
			strings.NewReader(`{"identifier":""}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "10.0.0.7:1234"
		r.Header.Set(DefaultClientIPHeader, addr)
		return do(p, r).StatusCode
	}

	if got := send("2001:db8:1:2::1"); got != http.StatusOK {
		t.Fatalf("first request in prefix A = %d, want 200", got)
	}
	if got := send("2001:db8:1:2::9"); got != http.StatusTooManyRequests {
		t.Fatalf("second request in prefix A = %d, want 429", got)
	}
	if got := send("2001:db8:1:3::1"); got != http.StatusOK {
		t.Fatalf("unrelated prefix B = %d, want 200 (budgets must not be shared)", got)
	}
}
