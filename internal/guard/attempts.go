package guard

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"go.uber.org/zap"
)

const sessionCookiePrefix = "ory_kratos_session"

type AttemptResult int

const (
	AttemptUnknown AttemptResult = iota
	AttemptSucceeded
	AttemptFailed
)

type Attempt struct {
	IdentifierKey string
	Flow          FlowType
	IP            netip.Addr
	Result        AttemptResult
	At            time.Time
}

type AttemptRecorder interface {
	RecordAttempt(ctx context.Context, a Attempt) error
}

type attemptCtxKey struct{}

type attemptRef struct {
	identifierKey string
	flow          FlowType
	ip            netip.Addr
}

func withAttemptRef(r *http.Request, s Signals) *http.Request {
	if s.IdentifierKey == "" {
		return r
	}
	ref := &attemptRef{identifierKey: s.IdentifierKey, flow: s.FlowType, ip: s.IP}
	return r.WithContext(context.WithValue(r.Context(), attemptCtxKey{}, ref))
}

func attemptRefFrom(ctx context.Context) *attemptRef {
	ref, _ := ctx.Value(attemptCtxKey{}).(*attemptRef)
	return ref
}

func classifyAttempt(resp *http.Response) AttemptResult {
	switch {
	case resp.StatusCode == http.StatusBadRequest, resp.StatusCode == http.StatusUnauthorized:
		return AttemptFailed
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return AttemptSucceeded
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		if hasSessionCookie(resp) {
			return AttemptSucceeded
		}
		return AttemptFailed
	default:
		return AttemptUnknown
	}
}

func hasSessionCookie(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, sessionCookiePrefix) && c.Value != "" {
			return true
		}
	}
	return false
}

func (p *Proxy) recordAttempt(resp *http.Response) {
	if p.recorder == nil || resp.Request == nil {
		return
	}
	ref := attemptRefFrom(resp.Request.Context())
	if ref == nil {
		return
	}
	result := classifyAttempt(resp)
	if result == AttemptUnknown {
		return
	}
	attempt := Attempt{
		IdentifierKey: ref.identifierKey,
		Flow:          ref.flow,
		IP:            ref.ip,
		Result:        result,
		At:            time.Now(),
	}
	if err := p.recorder.RecordAttempt(context.WithoutCancel(resp.Request.Context()), attempt); err != nil {
		p.log.Warn("recording attempt failed", zap.Error(err))
	}
}
