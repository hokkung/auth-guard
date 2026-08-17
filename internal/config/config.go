package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"time"

	env "github.com/caarlos0/env/v11"

	"github.com/fastworkco/auth-guard/internal/captcha"
	"github.com/fastworkco/auth-guard/internal/guard"
)

type Config struct {
	ListenAddr      string `env:"GUARD_LISTEN_ADDR"`
	AdminAddr       string `env:"GUARD_ADMIN_ADDR"`
	KratosPublicURL string `env:"GUARD_KRATOS_PUBLIC_URL"`
	PolicyFile      string `env:"GUARD_POLICY_FILE"`
	LogLevel        string `env:"GUARD_LOG_LEVEL"`

	Redis    RedisConfig    `envPrefix:"GUARD_REDIS_"`
	Captcha  CaptchaConfig  `envPrefix:"GUARD_CAPTCHA_"`
	Postgres PostgresConfig `envPrefix:"GUARD_POSTGRES_"`

	TrustedProxies []netip.Prefix `env:"GUARD_TRUSTED_PROXY_CIDRS"`
	ClientIPHeader string         `env:"GUARD_CLIENT_IP_HEADER"`
	BotScoreHeader string         `env:"GUARD_BOT_SCORE_HEADER"`

	MaxBodyBytes int64 `env:"GUARD_MAX_BODY_BYTES"`
	IPv6KeyBits  int   `env:"GUARD_IPV6_KEY_BITS"`
	FailClosed   bool  `env:"GUARD_FAIL_CLOSED"`

	UpstreamTimeout time.Duration `env:"GUARD_UPSTREAM_TIMEOUT"`
	ReadTimeout     time.Duration `env:"GUARD_READ_TIMEOUT"`
	WriteTimeout    time.Duration `env:"GUARD_WRITE_TIMEOUT"`
	IdleTimeout     time.Duration `env:"GUARD_IDLE_TIMEOUT"`
	ShutdownTimeout time.Duration `env:"GUARD_SHUTDOWN_TIMEOUT"`

	IdentifierPepper []byte                              `env:"-"`
	RiskWeights      guard.RiskWeights                   `env:"-"`
	Policies         map[guard.FlowType]guard.FlowPolicy `env:"-"`
}

type RedisConfig struct {
	Addr             string   `env:"ADDR"`
	Username         string   `env:"USERNAME"`
	Password         string   `env:"PASSWORD"`
	DB               int      `env:"DB"`
	KeyPrefix        string   `env:"KEY_PREFIX"`
	MasterName       string   `env:"MASTER_NAME"`
	SentinelAddrs    []string `env:"SENTINEL_ADDRS"`
	SentinelUsername string   `env:"SENTINEL_USERNAME"`
	SentinelPassword string   `env:"SENTINEL_PASSWORD"`
	RouteByLatency   bool     `env:"ROUTE_BY_LATENCY"`
	ReplicaReads     bool     `env:"REPLICA_READS"`
}

type CaptchaConfig struct {
	Provider     string        `env:"PROVIDER"`
	SiteKey      string        `env:"SITE_KEY"`
	Secret       string        `env:"SECRET"`
	VerifyURL    string        `env:"VERIFY_URL"`
	Timeout      time.Duration `env:"TIMEOUT"`
	PassTTL      time.Duration `env:"PASS_TTL"`
	PassMaxUses  int64         `env:"PASS_MAX_USES"`
	CookieName   string        `env:"COOKIE_NAME"`
	CookieSecure bool          `env:"COOKIE_SECURE"`
}

func (c CaptchaConfig) Enabled() bool {
	return c.Provider != ""
}

func (c CaptchaConfig) validate() error {
	if !c.Enabled() {
		return nil
	}
	if c.Secret == "" {
		return errors.New("config: GUARD_CAPTCHA_SECRET is required when a captcha provider is configured")
	}
	if c.SiteKey == "" {
		return errors.New("config: GUARD_CAPTCHA_SITE_KEY is required so the frontend can render the widget")
	}
	if c.VerifyURL == "" {
		if _, ok := captcha.VerifyURL(c.Provider); !ok {
			return fmt.Errorf("config: unknown captcha provider %q, want one of %v or set GUARD_CAPTCHA_VERIFY_URL",
				c.Provider, captcha.Providers())
		}
	}
	if c.PassTTL <= 0 {
		return errors.New("config: GUARD_CAPTCHA_PASS_TTL must be positive")
	}
	if c.PassMaxUses <= 0 {
		return errors.New("config: GUARD_CAPTCHA_PASS_MAX_USES must be positive")
	}
	return nil
}

type PostgresConfig struct {
	DSN               string        `env:"DSN"`
	MaxConns          int32         `env:"MAX_CONNS"`
	MinConns          int32         `env:"MIN_CONNS"`
	ConnectTimeout    time.Duration `env:"CONNECT_TIMEOUT"`
	Migrate           bool          `env:"MIGRATE"`
	ReputationWindow  time.Duration `env:"REPUTATION_WINDOW"`
	ReputationSamples int64         `env:"REPUTATION_MIN_SAMPLES"`
	ReputationCache   time.Duration `env:"REPUTATION_CACHE_TTL"`
	Retention         time.Duration `env:"RETENTION"`
	ReapInterval      time.Duration `env:"REAP_INTERVAL"`
	BlocklistRefresh  time.Duration `env:"BLOCKLIST_REFRESH"`
}

func (p PostgresConfig) Enabled() bool {
	return p.DSN != ""
}

func (p PostgresConfig) validate() error {
	if !p.Enabled() {
		return nil
	}
	switch {
	case p.ReputationWindow <= 0:
		return errors.New("config: GUARD_POSTGRES_REPUTATION_WINDOW must be positive")
	case p.ReputationSamples <= 0:
		return errors.New("config: GUARD_POSTGRES_REPUTATION_MIN_SAMPLES must be positive")
	case p.BlocklistRefresh <= 0:
		return errors.New("config: GUARD_POSTGRES_BLOCKLIST_REFRESH must be positive")
	case p.Retention <= 0:
		return errors.New("config: GUARD_POSTGRES_RETENTION must be positive")
	case p.ReapInterval <= 0:
		return errors.New("config: GUARD_POSTGRES_REAP_INTERVAL must be positive")
	case p.Retention < p.ReputationWindow:
		return errors.New("config: GUARD_POSTGRES_RETENTION is below the reputation window, rows would be deleted while still scoring")
	case p.MaxConns < 0 || p.MinConns < 0:
		return errors.New("config: postgres pool sizes must not be negative")
	case p.MaxConns > 0 && p.MinConns > p.MaxConns:
		return errors.New("config: GUARD_POSTGRES_MIN_CONNS is above GUARD_POSTGRES_MAX_CONNS")
	}
	return nil
}

type riskOverrides struct {
	BotScore   *float64 `env:"BOT_SCORE"`
	NoDeviceID *float64 `env:"NO_DEVICE_ID"`
	Reputation *float64 `env:"REPUTATION"`
}

type flowOverrides struct {
	IPPerMin         *int64         `env:"IP_PER_MIN"`
	IdentifierPerMin *int64         `env:"IDENTIFIER_PER_MIN"`
	ChallengeAt      *float64       `env:"CHALLENGE_AT"`
	BlockAt          *float64       `env:"BLOCK_AT"`
	ThrottleBackoff  *time.Duration `env:"THROTTLE_BACKOFF"`
}

type policyOverrides struct {
	Login        flowOverrides `envPrefix:"LOGIN_"`
	Registration flowOverrides `envPrefix:"REGISTRATION_"`
	Recovery     flowOverrides `envPrefix:"RECOVERY_"`
	Verification flowOverrides `envPrefix:"VERIFICATION_"`
	Settings     flowOverrides `envPrefix:"SETTINGS_"`
}

func (p policyOverrides) byFlow() map[guard.FlowType]flowOverrides {
	return map[guard.FlowType]flowOverrides{
		guard.FlowLogin:        p.Login,
		guard.FlowRegistration: p.Registration,
		guard.FlowRecovery:     p.Recovery,
		guard.FlowVerification: p.Verification,
		guard.FlowSettings:     p.Settings,
	}
}

func (r RedisConfig) Enabled() bool {
	return r.Addr != "" || len(r.SentinelAddrs) > 0
}

func (r RedisConfig) UsesSentinel() bool {
	return len(r.SentinelAddrs) > 0
}

func (r RedisConfig) validate() error {
	switch {
	case r.UsesSentinel() && r.Addr != "":
		return errors.New("config: set either GUARD_REDIS_ADDR or GUARD_REDIS_SENTINEL_ADDRS, not both")
	case r.UsesSentinel() && r.MasterName == "":
		return errors.New("config: GUARD_REDIS_MASTER_NAME is required when GUARD_REDIS_SENTINEL_ADDRS is set")
	case r.ReplicaReads:
		return errors.New("config: replica reads are unsupported, velocity counters must read and write the master")
	}
	return nil
}

func Defaults() Config {
	return Config{
		ListenAddr:      ":8080",
		AdminAddr:       "127.0.0.1:9090",
		LogLevel:        "info",
		ClientIPHeader:  guard.DefaultClientIPHeader,
		BotScoreHeader:  guard.DefaultBotScoreHeader,
		MaxBodyBytes:    256 << 10,
		IPv6KeyBits:     64,
		FailClosed:      false,
		UpstreamTimeout: 10 * time.Second,
		ReadTimeout:     15 * time.Second,
		WriteTimeout:    30 * time.Second,
		IdleTimeout:     60 * time.Second,
		ShutdownTimeout: 15 * time.Second,
		RiskWeights:     guard.DefaultRiskWeights,
		Policies:        defaultPolicies(),
		Redis:           RedisConfig{KeyPrefix: "authguard:"},
		Postgres: PostgresConfig{
			MaxConns:          10,
			ConnectTimeout:    5 * time.Second,
			Migrate:           false,
			ReputationWindow:  time.Hour,
			ReputationSamples: 5,
			ReputationCache:   10 * time.Second,
			Retention:         30 * 24 * time.Hour,
			ReapInterval:      time.Hour,
			BlocklistRefresh:  30 * time.Second,
		},
		Captcha: CaptchaConfig{
			Timeout:      5 * time.Second,
			PassTTL:      10 * time.Minute,
			PassMaxUses:  20,
			CookieName:   "guard_pass",
			CookieSecure: true,
		},
	}
}

var envOptions = env.Options{
	FuncMap: map[reflect.Type]env.ParserFunc{
		reflect.TypeFor[netip.Prefix](): parsePrefix,
	},
}

func Load() (Config, error) {
	c := Defaults()

	if path := strings.TrimSpace(os.Getenv("GUARD_POLICY_FILE")); path != "" {
		pf, err := LoadPolicyFile(path)
		if err != nil {
			return c, err
		}
		if err := pf.applyTo(&c); err != nil {
			return c, err
		}
	}

	if err := env.ParseWithOptions(&c, envOptions); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if err := c.applyRiskOverrides(); err != nil {
		return c, err
	}
	if err := c.applyPolicyOverrides(); err != nil {
		return c, err
	}

	c.normalize()
	return c, c.validate()
}

func (c *Config) applyRiskOverrides() error {
	var o riskOverrides
	opts := envOptions
	opts.Prefix = "GUARD_RISK_"
	if err := env.ParseWithOptions(&o, opts); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	setFloat(&c.RiskWeights.BotScore, o.BotScore)
	setFloat(&c.RiskWeights.NoDeviceID, o.NoDeviceID)
	setFloat(&c.RiskWeights.Reputation, o.Reputation)
	return nil
}

func (c *Config) applyPolicyOverrides() error {
	var o policyOverrides
	opts := envOptions
	opts.Prefix = "GUARD_FLOW_"
	if err := env.ParseWithOptions(&o, opts); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	for flow, ov := range o.byFlow() {
		p := c.Policies[flow]
		setInt64(&p.IPPerMin, ov.IPPerMin)
		setInt64(&p.IdentifierPerMin, ov.IdentifierPerMin)
		setFloat(&p.ChallengeAt, ov.ChallengeAt)
		setFloat(&p.BlockAt, ov.BlockAt)
		if ov.ThrottleBackoff != nil {
			p.ThrottleBackoff = *ov.ThrottleBackoff
		}
		c.Policies[flow] = p
	}

	for _, flow := range configurableFlows {
		p := c.Policies[flow]
		if p.ChallengeAt > p.BlockAt {
			return fmt.Errorf("config: flow %s challenge threshold %.2f above block threshold %.2f", flow, p.ChallengeAt, p.BlockAt)
		}
	}
	return nil
}

func (c *Config) normalize() {
	c.ListenAddr = strings.TrimSpace(c.ListenAddr)
	c.AdminAddr = strings.TrimSpace(c.AdminAddr)
	c.KratosPublicURL = strings.TrimSpace(c.KratosPublicURL)
	c.PolicyFile = strings.TrimSpace(c.PolicyFile)

	if c.LogLevel = strings.TrimSpace(c.LogLevel); c.LogLevel == "" {
		c.LogLevel = "info"
	}
	c.Captcha.Provider = strings.ToLower(strings.TrimSpace(c.Captcha.Provider))
	c.Captcha.SiteKey = strings.TrimSpace(c.Captcha.SiteKey)
	c.Captcha.VerifyURL = strings.TrimSpace(c.Captcha.VerifyURL)
	if c.Captcha.CookieName = strings.TrimSpace(c.Captcha.CookieName); c.Captcha.CookieName == "" {
		c.Captcha.CookieName = "guard_pass"
	}

	c.Postgres.DSN = strings.TrimSpace(c.Postgres.DSN)

	c.Redis.Addr = strings.TrimSpace(c.Redis.Addr)
	c.Redis.MasterName = strings.TrimSpace(c.Redis.MasterName)
	c.Redis.SentinelAddrs = trimAll(c.Redis.SentinelAddrs)

	c.TrustedProxies = dropInvalidPrefixes(c.TrustedProxies)
	c.ClientIPHeader = strings.TrimSpace(c.ClientIPHeader)
	c.BotScoreHeader = strings.TrimSpace(c.BotScoreHeader)

	if pepper := os.Getenv("GUARD_IDENTIFIER_PEPPER"); pepper != "" {
		c.IdentifierPepper = []byte(pepper)
	}
}

func (c Config) validate() error {
	if c.KratosPublicURL == "" {
		return errors.New("config: GUARD_KRATOS_PUBLIC_URL is required")
	}
	if c.ListenAddr == "" {
		return errors.New("config: GUARD_LISTEN_ADDR is required")
	}
	if len(c.IdentifierPepper) == 0 {
		return errors.New("config: GUARD_IDENTIFIER_PEPPER is required so velocity keys survive restarts")
	}
	if len(c.IdentifierPepper) < 32 {
		return errors.New("config: GUARD_IDENTIFIER_PEPPER must be at least 32 bytes")
	}
	if c.MaxBodyBytes <= 0 {
		return errors.New("config: GUARD_MAX_BODY_BYTES must be positive")
	}
	if len(c.TrustedProxies) > 0 && c.ClientIPHeader == "" {
		return errors.New("config: GUARD_CLIENT_IP_HEADER is required when GUARD_TRUSTED_PROXY_CIDRS is set, otherwise every client collapses into the proxy's velocity bucket")
	}
	if c.IPv6KeyBits < 32 || c.IPv6KeyBits > 128 {
		return fmt.Errorf("config: GUARD_IPV6_KEY_BITS must be between 32 and 128, got %d", c.IPv6KeyBits)
	}
	if err := c.Captcha.validate(); err != nil {
		return err
	}
	if err := c.Postgres.validate(); err != nil {
		return err
	}
	return c.Redis.validate()
}

func defaultPolicies() map[guard.FlowType]guard.FlowPolicy {
	return map[guard.FlowType]guard.FlowPolicy{
		guard.FlowLogin:        {ChallengeAt: 0.35, BlockAt: 0.60, IPPerMin: 30, IdentifierPerMin: 10, ThrottleBackoff: 30 * time.Second},
		guard.FlowRegistration: {ChallengeAt: 0.30, BlockAt: 0.55, IPPerMin: 10, IdentifierPerMin: 5, ThrottleBackoff: 60 * time.Second},
		guard.FlowRecovery:     {ChallengeAt: 0.30, BlockAt: 0.50, IPPerMin: 10, IdentifierPerMin: 3, ThrottleBackoff: 60 * time.Second},
		guard.FlowVerification: {ChallengeAt: 0.35, BlockAt: 0.60, IPPerMin: 20, IdentifierPerMin: 5, ThrottleBackoff: 60 * time.Second},
		guard.FlowSettings:     {ChallengeAt: 0.45, BlockAt: 0.65, IPPerMin: 30, IdentifierPerMin: 15, ThrottleBackoff: 30 * time.Second},
	}
}

func parsePrefix(v string) (any, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return netip.Prefix{}, nil
	}
	pfx, err := netip.ParsePrefix(v)
	if err != nil {
		addr, addrErr := netip.ParseAddr(v)
		if addrErr != nil {
			return nil, fmt.Errorf("%q is not a CIDR or IP address", v)
		}
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	}
	return pfx.Masked(), nil
}

func parsePrefixes(parts []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range parts {
		pfx, err := parsePrefix(part)
		if err != nil {
			return nil, err
		}
		if p := pfx.(netip.Prefix); p.IsValid() {
			out = append(out, p)
		}
	}
	return out, nil
}

func dropInvalidPrefixes(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if p.IsValid() {
			out = append(out, p)
		}
	}
	return out
}

func trimAll(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
