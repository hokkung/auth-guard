package guard

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

type recordingRecorder struct {
	mu   sync.Mutex
	seen []Attempt
}

func (r *recordingRecorder) RecordAttempt(_ context.Context, a Attempt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, a)
	return nil
}

func (r *recordingRecorder) all() []Attempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Attempt(nil), r.seen...)
}

func responseWith(status string, cookies ...string) *http.Response {
	raw := "HTTP/1.1 " + status + "\r\n"
	for _, c := range cookies {
		raw += "Set-Cookie: " + c + "\r\n"
	}
	raw += "\r\n"
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		panic(err)
	}
	return resp
}

func TestClassifyAttempt(t *testing.T) {
	cases := []struct {
		name string
		resp *http.Response
		want AttemptResult
	}{
		{"api failure", responseWith("400 Bad Request"), AttemptFailed},
		{"unauthorized", responseWith("401 Unauthorized"), AttemptFailed},
		{"api success", responseWith("200 OK"), AttemptSucceeded},
		{"browser success", responseWith("303 See Other", "ory_kratos_session=abc; Path=/"), AttemptSucceeded},
		{"browser failure", responseWith("303 See Other"), AttemptFailed},
		{"browser failure with unrelated cookie", responseWith("303 See Other", "csrf_token=xyz; Path=/"), AttemptFailed},
		{"empty session cookie", responseWith("303 See Other", "ory_kratos_session=; Path=/"), AttemptFailed},
		{"upstream error", responseWith("502 Bad Gateway"), AttemptUnknown},
		{"forbidden", responseWith("403 Forbidden"), AttemptUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyAttempt(tc.resp); got != tc.want {
				t.Fatalf("classifyAttempt = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAttemptRecordedOnlyForIdentifiedRequests(t *testing.T) {
	rec := &recordingRecorder{}
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		AttemptRecorder: rec,
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 1, BlockAt: 1.1, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	withID := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.com"}`))
	withID.Header.Set("Content-Type", "application/json")
	withID.RemoteAddr = "203.0.113.9:1000"
	do(p, withID)

	do(p, httptest.NewRequest(http.MethodGet, "/self-service/login/browser", nil))

	seen := rec.all()
	if len(seen) != 1 {
		t.Fatalf("recorded %d attempts, want only the one carrying an identifier", len(seen))
	}
	if seen[0].IdentifierKey == "" {
		t.Error("attempt missing identifier key")
	}
	if seen[0].Flow != FlowLogin {
		t.Errorf("flow = %q", seen[0].Flow)
	}
	if seen[0].IP != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("ip = %v", seen[0].IP)
	}
	if seen[0].Result != AttemptSucceeded {
		t.Errorf("result = %v, the stub upstream returns 200", seen[0].Result)
	}
}

func TestRejectedRequestsAreNotRecorded(t *testing.T) {
	rec := &recordingRecorder{}
	bl := ipBlocklist(netip.MustParsePrefix("203.0.113.0/24"))
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{KratosPublicURL: up.URL, AttemptRecorder: rec, Blocklist: bl})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.com"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.9:1000"
	do(p, r)

	if n := len(rec.all()); n != 0 {
		t.Fatalf("recorded %d attempts, want 0 since the request never reached Kratos", n)
	}
}

func TestReputationFeedsTheRiskScore(t *testing.T) {
	up := newUpstream(t, &upstreamSpy{})
	p := testProxy(t, Options{
		KratosPublicURL: up.URL,
		Reputation:      fixedReputation(1),
		Policies:        map[FlowType]FlowPolicy{FlowLogin: {ChallengeAt: 0.25, BlockAt: 0.9, IPPerMin: 100, IdentifierPerMin: 100}},
	})

	r := httptest.NewRequest(http.MethodPost, "/self-service/login", strings.NewReader(`{"identifier":"a@b.com"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Device-Id", "dev-1")

	resp := do(p, r)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want a bad reputation alone to reach the challenge threshold", resp.StatusCode)
	}
}

type fixedReputation float64

func (f fixedReputation) IdentifierScore(context.Context, string) (float64, error) {
	return float64(f), nil
}
