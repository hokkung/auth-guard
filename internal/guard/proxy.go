package guard

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	defaultMaxBodyBytes    = 256 << 10
	defaultUpstreamTimeout = 10 * time.Second
	defaultIPv6KeyBits     = 64
	maxIPv6KeyBits         = 128
)

type Options struct {
	KratosPublicURL  string
	Velocity         VelocityStore
	Blocklist        Blocklist
	Reputation       Reputation
	Challenger       Challenger
	Challenge        ChallengeConfig
	AttemptRecorder  AttemptRecorder
	Policies         map[FlowType]FlowPolicy
	DefaultPolicy    *FlowPolicy
	RiskWeights      *RiskWeights
	TrustedProxies   []netip.Prefix
	ClientIPHeader   string
	BotScoreHeader   string
	IdentifierPepper []byte
	MaxBodyBytes     int64
	UpstreamTimeout  time.Duration
	IPv6KeyBits      int
	FailClosed       bool
	Outcomes         chan<- Outcome
	Logger           *zap.Logger
	Transport        http.RoundTripper
}

type Proxy struct {
	kratos           *httputil.ReverseProxy
	target           *url.URL
	vel              VelocityStore
	blocklist        Blocklist
	rep              Reputation
	challenger       Challenger
	challenge        ChallengeConfig
	recorder         AttemptRecorder
	policies         map[FlowType]FlowPolicy
	defaultPolicy    FlowPolicy
	risk             RiskWeights
	trustedProxies   []netip.Prefix
	clientIPHeader   string
	botScoreHeader   string
	identifierPepper []byte
	maxBodyBytes     int64
	upstreamTimeout  time.Duration
	ipv6KeyBits      int
	failClosed       bool
	outcomes         chan<- Outcome
	log              *zap.Logger
}

func New(opts Options) (*Proxy, error) {
	if opts.KratosPublicURL == "" {
		return nil, errors.New("guard: KratosPublicURL is required")
	}
	target, err := url.Parse(opts.KratosPublicURL)
	if err != nil {
		return nil, fmt.Errorf("guard: parse kratos url: %w", err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("guard: kratos url scheme %q unsupported", target.Scheme)
	}
	if target.Host == "" {
		return nil, errors.New("guard: kratos url must include a host")
	}
	if opts.Velocity == nil {
		return nil, errors.New("guard: Velocity store is required")
	}

	p := &Proxy{
		target:           target,
		vel:              opts.Velocity,
		blocklist:        noopBlocklist{},
		rep:              noopReputation{},
		challenger:       noopChallenger{},
		challenge:        opts.Challenge.withDefaults(),
		recorder:         opts.AttemptRecorder,
		policies:         opts.Policies,
		defaultPolicy:    DefaultFlowPolicy,
		risk:             DefaultRiskWeights,
		trustedProxies:   opts.TrustedProxies,
		clientIPHeader:   opts.ClientIPHeader,
		botScoreHeader:   opts.BotScoreHeader,
		identifierPepper: opts.IdentifierPepper,
		maxBodyBytes:     opts.MaxBodyBytes,
		upstreamTimeout:  opts.UpstreamTimeout,
		ipv6KeyBits:      opts.IPv6KeyBits,
		failClosed:       opts.FailClosed,
		outcomes:         opts.Outcomes,
		log:              opts.Logger,
	}
	if opts.Blocklist != nil {
		p.blocklist = opts.Blocklist
	}
	if opts.Reputation != nil {
		p.rep = opts.Reputation
	}
	if opts.Challenger != nil {
		p.challenger = opts.Challenger
	}
	if opts.DefaultPolicy != nil {
		p.defaultPolicy = *opts.DefaultPolicy
	}
	if opts.RiskWeights != nil {
		p.risk = *opts.RiskWeights
	}
	if p.policies == nil {
		p.policies = map[FlowType]FlowPolicy{}
	}
	if p.maxBodyBytes <= 0 {
		p.maxBodyBytes = defaultMaxBodyBytes
	}
	if p.upstreamTimeout <= 0 {
		p.upstreamTimeout = defaultUpstreamTimeout
	}
	if p.ipv6KeyBits <= 0 || p.ipv6KeyBits > maxIPv6KeyBits {
		p.ipv6KeyBits = defaultIPv6KeyBits
	}
	if p.clientIPHeader == "" {
		p.clientIPHeader = DefaultClientIPHeader
	}
	p.clientIPHeader = http.CanonicalHeaderKey(p.clientIPHeader)
	if p.botScoreHeader != "" {
		p.botScoreHeader = http.CanonicalHeaderKey(p.botScoreHeader)
	}
	if p.log == nil {
		p.log = zap.L()
	}
	if len(p.identifierPepper) == 0 {
		pepper := make([]byte, 32)
		if _, err := rand.Read(pepper); err != nil {
			return nil, fmt.Errorf("guard: generate identifier pepper: %w", err)
		}
		p.identifierPepper = pepper
		p.log.Warn("no identifier pepper configured, generated an ephemeral one")
	}

	transport := opts.Transport
	if transport == nil {
		transport = defaultTransport()
	}
	errorLog, err := zap.NewStdLogAt(p.log, zapcore.WarnLevel)
	if err != nil {
		return nil, fmt.Errorf("guard: build proxy error log: %w", err)
	}
	p.kratos = &httputil.ReverseProxy{
		Rewrite:      p.rewrite,
		Transport:    transport,
		ErrorHandler: p.upstreamError,
		ErrorLog:     errorLog,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			p.recordAttempt(resp)
			return nil
		},
	}
	return p, nil
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	pr.SetURL(p.target)
	pr.Out.Host = p.target.Host

	for _, h := range strippedRequestHeaders {
		pr.Out.Header.Del(h)
	}
	if ip := p.clientIP(pr.In); ip.IsValid() {
		pr.Out.Header.Set("X-Forwarded-For", ip.String())
	}
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	pr.Out.Header.Set("X-Forwarded-Proto", schemeOf(pr.In))
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, m := lookupRoute(r.Method, r.URL.Path)
	switch m {
	case matchNone:
		p.reject(w, r, Signals{Method: r.Method, Path: r.URL.Path, IP: p.clientIP(r)},
			Decision{Action: ActionDeny, Reason: "route_not_allowlisted"}, http.StatusNotFound, "not_found")
		return
	case matchPath:
		w.Header().Set("Allow", allowHeader(rt))
		p.reject(w, r, Signals{FlowType: rt.flow, Method: r.Method, Path: r.URL.Path, IP: p.clientIP(r)},
			Decision{Action: ActionDeny, Reason: "method_not_allowed"}, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	if r.Method == http.MethodOptions {
		p.forward(w, r)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.upstreamTimeout)
	defer cancel()
	r = r.WithContext(ctx)

	if !rt.protected {
		p.forward(w, r)
		return
	}

	s, err := p.collectSignals(r, rt)
	if err != nil {
		p.log.Warn("signal collection failed", zap.String("path", r.URL.Path), zap.Error(err))
		if p.failClosed {
			p.reject(w, r, s, Decision{Action: ActionBlock, Reason: "signal_error"}, http.StatusForbidden, "request_blocked")
			return
		}
		p.emit(s, Decision{Action: ActionAllow, Reason: "signal_error_fail_open"})
		p.forward(w, r)
		return
	}

	d := p.evaluate(ctx, &s, readChallengeTokens(r, p.challenge.CookieName))
	p.emit(s, d)

	switch d.Action {
	case ActionAllow:
		if d.IssuePass {
			p.issuePass(w, s)
		}
		p.forward(w, withAttemptRef(r, s))
	case ActionThrottle:
		p.write(w, http.StatusTooManyRequests, "rate_limited", d.RetryAfter)
	case ActionChallenge:
		p.writeChallenge(w)
	default:
		p.write(w, http.StatusForbidden, "request_blocked", 0)
	}
}

func (p *Proxy) evaluate(ctx context.Context, s *Signals, ch challengeTokens) Decision {
	fc := p.policy(s.FlowType)

	blocked, reason, err := p.blocklist.Contains(ctx, *s)
	switch {
	case err != nil && p.failClosed:
		p.log.Warn("blocklist lookup failed, failing closed", zap.Error(err))
		return Decision{Action: ActionBlock, Reason: "blocklist_error"}
	case err != nil:
		p.log.Warn("blocklist lookup failed, failing open", zap.Error(err))
	case blocked:
		return Decision{Action: ActionBlock, Reason: reason}
	}

	if s.IP.IsValid() && fc.IPPerMin > 0 {
		v, err := p.vel.Allow(ctx, "vel:ip:"+string(s.FlowType)+":"+p.ipKey(s.IP), fc.IPPerMin, time.Minute)
		if p.storeBlocks(v, err) {
			return Decision{Action: ActionThrottle, Reason: "ip_velocity", RetryAfter: retryAfterOr(v, fc.ThrottleBackoff)}
		}
	}
	if s.IdentifierKey != "" && fc.IdentifierPerMin > 0 {
		v, err := p.vel.Allow(ctx, "vel:id:"+string(s.FlowType)+":"+s.IdentifierKey, fc.IdentifierPerMin, time.Minute)
		if p.storeBlocks(v, err) {
			return Decision{Action: ActionThrottle, Reason: "identifier_velocity", RetryAfter: retryAfterOr(v, fc.ThrottleBackoff)}
		}
	}

	if p.challengeEnabled() {
		if p.passAccepted(ctx, ch.pass, *s) {
			return Decision{Action: ActionAllow, Reason: "challenge_pass"}
		}
		if ch.captcha != "" {
			ok, err := p.challenger.Verify(ctx, ch.captcha, s.IP)
			switch {
			case err != nil:
				p.log.Warn("captcha verification failed", zap.Error(err), zap.Bool("fail_closed", p.failClosed))
				if p.failClosed {
					return Decision{Action: ActionBlock, Reason: "captcha_error"}
				}
			case ok:
				return Decision{Action: ActionAllow, Reason: "captcha_solved", IssuePass: true}
			default:
				return Decision{Action: ActionChallenge, Reason: "captcha_rejected"}
			}
		}
	}

	score := p.score(ctx, s)
	switch {
	case score >= fc.BlockAt:
		return Decision{Action: ActionBlock, Score: score, Reason: "risk_block"}
	case score >= fc.ChallengeAt:
		return Decision{Action: ActionChallenge, Score: score, Reason: "risk_challenge"}
	default:
		return Decision{Action: ActionAllow, Score: score, Reason: "ok"}
	}
}

func (p *Proxy) score(ctx context.Context, s *Signals) float64 {
	var score float64
	if s.BotScored {
		score += float64(100-s.BotScore) / 100 * p.risk.BotScore
	}
	if s.DeviceID == "" {
		score += p.risk.NoDeviceID
	}
	if s.IdentifierKey != "" {
		if rep, err := p.rep.IdentifierScore(ctx, s.IdentifierKey); err == nil {
			score += clamp01(rep) * p.risk.Reputation
		}
	}
	return clamp01(score)
}

func (p *Proxy) policy(f FlowType) FlowPolicy {
	if fc, ok := p.policies[f]; ok {
		return fc
	}
	return p.defaultPolicy
}

func (p *Proxy) storeBlocks(v Verdict, err error) bool {
	if err != nil {
		p.log.Warn("velocity store error", zap.Error(err), zap.Bool("fail_closed", p.failClosed))
		return p.failClosed
	}
	return v.Exceeded
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	p.kratos.ServeHTTP(w, r)
}

func (p *Proxy) reject(w http.ResponseWriter, r *http.Request, s Signals, d Decision, status int, code string) {
	p.emit(s, d)
	p.log.Info("request rejected",
		zap.String("action", d.Action.String()), zap.String("reason", d.Reason),
		zap.String("method", r.Method), zap.String("path", r.URL.Path), zap.String("ip", ipString(s.IP)))
	p.write(w, status, code, d.RetryAfter)
}

func (p *Proxy) write(w http.ResponseWriter, status int, code string, retryAfter time.Duration) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if retryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(int(retryAfter.Round(time.Second).Seconds())))
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (p *Proxy) writeChallenge(w http.ResponseWriter) {
	if !p.challengeEnabled() {
		p.write(w, http.StatusForbidden, "challenge_required", 0)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(challengeResponse{
		Error: "challenge_required",
		Challenge: challengeDetail{
			Type:     "captcha",
			Provider: p.challenge.Provider,
			SiteKey:  p.challenge.SiteKey,
			Header:   CaptchaHeader,
		},
	})
}

func (p *Proxy) upstreamError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := http.StatusBadGateway, "upstream_unavailable"
	if errors.Is(err, context.DeadlineExceeded) {
		status, code = http.StatusGatewayTimeout, "upstream_timeout"
	}
	p.log.Error("upstream request failed", zap.String("path", r.URL.Path), zap.Error(err))
	p.write(w, status, code, 0)
}

func (p *Proxy) emit(s Signals, d Decision) {
	if p.outcomes == nil {
		return
	}
	s.Identifier = ""
	select {
	case p.outcomes <- Outcome{Signals: s, Decision: d, At: time.Now()}:
	default:
		p.log.Warn("outcome buffer full, dropping outcome")
	}
}

func defaultTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

func allowHeader(rt route) string {
	return strings.Join(append(slices.Clone(rt.methods), http.MethodOptions), ", ")
}

func schemeOf(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func retryAfterOr(v Verdict, fallback time.Duration) time.Duration {
	if v.RetryAfter > 0 {
		return v.RetryAfter
	}
	if fallback > 0 {
		return fallback
	}
	return time.Minute
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}
