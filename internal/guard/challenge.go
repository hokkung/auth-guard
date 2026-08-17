package guard

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
)

const (
	CaptchaHeader        = "X-Guard-Captcha"
	PassHeader           = "X-Guard-Pass"
	defaultPassCookie    = "guard_pass"
	defaultPassTTL       = 10 * time.Minute
	defaultPassMaxUses   = 20
	passVersion          = "v1"
	passDerivationLabel  = "auth-guard/challenge-pass/v1"
	maxChallengeTokenLen = 4096
)

type Challenger interface {
	Verify(ctx context.Context, token string, ip netip.Addr) (bool, error)
}

type ChallengeConfig struct {
	Provider     string
	SiteKey      string
	PassTTL      time.Duration
	PassMaxUses  int64
	CookieName   string
	CookieSecure bool
}

func (c ChallengeConfig) withDefaults() ChallengeConfig {
	if c.PassTTL <= 0 {
		c.PassTTL = defaultPassTTL
	}
	if c.PassMaxUses <= 0 {
		c.PassMaxUses = defaultPassMaxUses
	}
	if c.CookieName == "" {
		c.CookieName = defaultPassCookie
	}
	return c
}

type challengeTokens struct {
	captcha string
	pass    string
}

type challengeResponse struct {
	Error     string          `json:"error"`
	Challenge challengeDetail `json:"challenge"`
}

type challengeDetail struct {
	Type     string `json:"type"`
	Provider string `json:"provider"`
	SiteKey  string `json:"site_key"`
	Header   string `json:"header"`
}

type noopChallenger struct{}

func (noopChallenger) Verify(context.Context, string, netip.Addr) (bool, error) {
	return false, errors.New("guard: no challenger configured")
}

func (p *Proxy) challengeEnabled() bool {
	_, noop := p.challenger.(noopChallenger)
	return !noop
}

func readChallengeTokens(r *http.Request, cookieName string) challengeTokens {
	t := challengeTokens{
		captcha: truncate(strings.TrimSpace(r.Header.Get(CaptchaHeader)), maxChallengeTokenLen),
		pass:    truncate(strings.TrimSpace(r.Header.Get(PassHeader)), maxChallengeTokenLen),
	}
	if t.pass == "" && cookieName != "" {
		if c, err := r.Cookie(cookieName); err == nil {
			t.pass = truncate(strings.TrimSpace(c.Value), maxChallengeTokenLen)
		}
	}
	return t
}

func (p *Proxy) passKey() []byte {
	mac := hmac.New(sha256.New, p.identifierPepper)
	mac.Write([]byte(passDerivationLabel))
	return mac.Sum(nil)
}

func (p *Proxy) mintPass(s Signals, now time.Time) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := strings.Join([]string{
		passVersion,
		string(s.FlowType),
		p.ipKey(s.IP),
		strconv.FormatInt(now.Add(p.challenge.PassTTL).Unix(), 10),
		hex.EncodeToString(nonce),
	}, "|")

	mac := hmac.New(sha256.New, p.passKey())
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (p *Proxy) parsePass(token string, s Signals, now time.Time) (nonce string, ok bool) {
	raw, sig, found := strings.Cut(token, ".")
	if !found {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return "", false
	}

	mac := hmac.New(sha256.New, p.passKey())
	mac.Write(payload)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return "", false
	}

	parts := strings.Split(string(payload), "|")
	if len(parts) != 5 || parts[0] != passVersion {
		return "", false
	}
	if parts[1] != string(s.FlowType) || parts[2] != p.ipKey(s.IP) {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || now.Unix() >= exp {
		return "", false
	}
	return parts[4], true
}

func (p *Proxy) passAccepted(ctx context.Context, token string, s Signals) bool {
	if token == "" {
		return false
	}
	nonce, ok := p.parsePass(token, s, time.Now())
	if !ok {
		return false
	}
	v, err := p.vel.Allow(ctx, "chal:pass:"+nonce, p.challenge.PassMaxUses, p.challenge.PassTTL)
	if err != nil {
		p.log.Warn("challenge pass use counter failed", zap.Error(err), zap.Bool("fail_closed", p.failClosed))
		return !p.failClosed
	}
	return !v.Exceeded
}

func (p *Proxy) issuePass(w http.ResponseWriter, s Signals) {
	token, err := p.mintPass(s, time.Now())
	if err != nil {
		p.log.Error("minting challenge pass failed", zap.Error(err))
		return
	}
	w.Header().Set(PassHeader, token)
	http.SetCookie(w, &http.Cookie{
		Name:     p.challenge.CookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(p.challenge.PassTTL.Seconds()),
		HttpOnly: true,
		Secure:   p.challenge.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}
