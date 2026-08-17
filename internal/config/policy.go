package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"time"

	"github.com/fastworkco/auth-guard/internal/guard"
)

const PolicyFileVersion = 1

var configurableFlows = []guard.FlowType{
	guard.FlowLogin,
	guard.FlowRegistration,
	guard.FlowRecovery,
	guard.FlowVerification,
	guard.FlowSettings,
}

type PolicyFile struct {
	Version    int                     `json:"version"`
	Global     *globalSection          `json:"global"`
	Networks   *networkSection         `json:"networks"`
	Risk       *riskSection            `json:"risk_weights"`
	Challenge  *challengeSection       `json:"challenge"`
	Reputation *reputationSection      `json:"reputation"`
	Flows      map[string]*flowSection `json:"flows"`
}

type reputationSection struct {
	Window           *jsonDuration `json:"window"`
	MinSamples       *int64        `json:"min_samples"`
	CacheTTL         *jsonDuration `json:"cache_ttl"`
	BlocklistRefresh *jsonDuration `json:"blocklist_refresh"`
}

type challengeSection struct {
	Provider     *string       `json:"provider"`
	SiteKey      *string       `json:"site_key"`
	VerifyURL    *string       `json:"verify_url"`
	PassTTL      *jsonDuration `json:"pass_ttl"`
	PassMaxUses  *int64        `json:"pass_max_uses"`
	CookieName   *string       `json:"cookie_name"`
	CookieSecure *bool         `json:"cookie_secure"`
}

type globalSection struct {
	MaxBodyBytes *int64 `json:"max_body_bytes"`
	IPv6KeyBits  *int   `json:"ipv6_key_bits"`
	FailClosed   *bool  `json:"fail_closed"`
}

type networkSection struct {
	TrustedProxies []string `json:"trusted_proxies"`
	ClientIPHeader *string  `json:"client_ip_header"`
	BotScoreHeader *string  `json:"bot_score_header"`
}

type riskSection struct {
	BotScore   *float64 `json:"bot_score"`
	NoDeviceID *float64 `json:"no_device_id"`
	Reputation *float64 `json:"reputation"`
}

type flowSection struct {
	IPPerMin         *int64        `json:"ip_per_min"`
	IdentifierPerMin *int64        `json:"identifier_per_min"`
	ChallengeAt      *float64      `json:"challenge_at"`
	BlockAt          *float64      `json:"block_at"`
	ThrottleBackoff  *jsonDuration `json:"throttle_backoff"`
}

type jsonDuration time.Duration

func (d *jsonDuration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`must be a duration string such as "30s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	if v < 0 {
		return fmt.Errorf("duration %q must not be negative", s)
	}
	*d = jsonDuration(v)
	return nil
}

func LoadPolicyFile(path string) (PolicyFile, error) {
	var pf PolicyFile
	f, err := os.Open(path)
	if err != nil {
		return pf, fmt.Errorf("policy: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return pf, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	if dec.More() {
		return pf, fmt.Errorf("policy: %s contains trailing content after the top-level object", path)
	}
	if pf.Version != PolicyFileVersion {
		return pf, fmt.Errorf("policy: %s version %d unsupported, want %d", path, pf.Version, PolicyFileVersion)
	}
	return pf, pf.validate(path)
}

func (pf PolicyFile) validate(path string) error {
	for _, name := range sortedKeys(pf.Flows) {
		if !slices.Contains(configurableFlows, guard.FlowType(name)) {
			return fmt.Errorf("policy: %s: unknown flow %q, want one of %v", path, name, configurableFlows)
		}
		f := pf.Flows[name]
		if f == nil {
			continue
		}
		for _, t := range []struct {
			field string
			val   *float64
		}{{"challenge_at", f.ChallengeAt}, {"block_at", f.BlockAt}} {
			if t.val != nil && (*t.val < 0 || *t.val > 1) {
				return fmt.Errorf("policy: %s: flow %s %s %.2f out of range 0..1", path, name, t.field, *t.val)
			}
		}
		for _, l := range []struct {
			field string
			val   *int64
		}{{"ip_per_min", f.IPPerMin}, {"identifier_per_min", f.IdentifierPerMin}} {
			if l.val != nil && *l.val < 0 {
				return fmt.Errorf("policy: %s: flow %s %s must not be negative", path, name, l.field)
			}
		}
	}
	if g := pf.Global; g != nil {
		if g.MaxBodyBytes != nil && *g.MaxBodyBytes <= 0 {
			return fmt.Errorf("policy: %s: global.max_body_bytes must be positive", path)
		}
	}
	if r := pf.Risk; r != nil {
		for _, w := range []struct {
			field string
			val   *float64
		}{
			{"bot_score", r.BotScore},
			{"no_device_id", r.NoDeviceID},
			{"reputation", r.Reputation},
		} {
			if w.val != nil && (*w.val < 0 || *w.val > 1) {
				return fmt.Errorf("policy: %s: risk_weights.%s %.2f out of range 0..1", path, w.field, *w.val)
			}
		}
	}
	return nil
}

func (pf PolicyFile) applyTo(c *Config) error {
	if g := pf.Global; g != nil {
		if g.IPv6KeyBits != nil {
			c.IPv6KeyBits = *g.IPv6KeyBits
		}
		setInt64(&c.MaxBodyBytes, g.MaxBodyBytes)
		if g.FailClosed != nil {
			c.FailClosed = *g.FailClosed
		}
	}

	if n := pf.Networks; n != nil {
		setString(&c.ClientIPHeader, n.ClientIPHeader)
		setString(&c.BotScoreHeader, n.BotScoreHeader)
		if n.TrustedProxies != nil {
			pfx, err := parsePrefixes(n.TrustedProxies)
			if err != nil {
				return fmt.Errorf("policy: networks.trusted_proxies: %w", err)
			}
			c.TrustedProxies = pfx
		}
	}

	if ch := pf.Challenge; ch != nil {
		setString(&c.Captcha.Provider, ch.Provider)
		setString(&c.Captcha.SiteKey, ch.SiteKey)
		setString(&c.Captcha.VerifyURL, ch.VerifyURL)
		setString(&c.Captcha.CookieName, ch.CookieName)
		setInt64(&c.Captcha.PassMaxUses, ch.PassMaxUses)
		if ch.PassTTL != nil {
			c.Captcha.PassTTL = time.Duration(*ch.PassTTL)
		}
		if ch.CookieSecure != nil {
			c.Captcha.CookieSecure = *ch.CookieSecure
		}
	}

	if rp := pf.Reputation; rp != nil {
		setInt64(&c.Postgres.ReputationSamples, rp.MinSamples)
		for _, d := range []struct {
			src *jsonDuration
			dst *time.Duration
		}{
			{rp.Window, &c.Postgres.ReputationWindow},
			{rp.CacheTTL, &c.Postgres.ReputationCache},
			{rp.BlocklistRefresh, &c.Postgres.BlocklistRefresh},
		} {
			if d.src != nil {
				*d.dst = time.Duration(*d.src)
			}
		}
	}

	if r := pf.Risk; r != nil {
		setFloat(&c.RiskWeights.BotScore, r.BotScore)
		setFloat(&c.RiskWeights.NoDeviceID, r.NoDeviceID)
		setFloat(&c.RiskWeights.Reputation, r.Reputation)
	}

	for _, name := range sortedKeys(pf.Flows) {
		f := pf.Flows[name]
		if f == nil {
			continue
		}
		flow := guard.FlowType(name)
		p := c.Policies[flow]
		setInt64(&p.IPPerMin, f.IPPerMin)
		setInt64(&p.IdentifierPerMin, f.IdentifierPerMin)
		setFloat(&p.ChallengeAt, f.ChallengeAt)
		setFloat(&p.BlockAt, f.BlockAt)
		if f.ThrottleBackoff != nil {
			p.ThrottleBackoff = time.Duration(*f.ThrottleBackoff)
		}
		c.Policies[flow] = p
	}
	return nil
}

func setInt64(dst *int64, src *int64) {
	if src != nil {
		*dst = *src
	}
}

func setString(dst *string, src *string) {
	if src != nil {
		*dst = *src
	}
}

func setFloat(dst *float64, src *float64) {
	if src != nil {
		*dst = *src
	}
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
