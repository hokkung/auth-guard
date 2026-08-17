package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastworkco/auth-guard/internal/guard"
)

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

func loadWithPolicy(t *testing.T, body string) (Config, error) {
	t.Helper()
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", writePolicy(t, body))
	return Load()
}

func TestPolicyFileOverridesDefaults(t *testing.T) {
	c, err := loadWithPolicy(t, `{
	  "version": 1,
	  "global": {"fail_closed": true},
	  "networks": {"trusted_proxies": ["10.0.0.0/8", "192.168.1.1"], "bot_score_header": "X-Edge-Bot"},
	  "risk_weights": {"bot_score": 0.5, "no_device_id": 0.05},
	  "flows": {"login": {"ip_per_min": 7, "throttle_backoff": "90s"}}
	}`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if !c.FailClosed {
		t.Error("FailClosed = false, want true")
	}
	if c.MaxBodyBytes != 256<<10 {
		t.Errorf("MaxBodyBytes = %d, want the default to survive an omitted field", c.MaxBodyBytes)
	}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[1].String() != "192.168.1.1/32" {
		t.Errorf("TrustedProxies = %v", c.TrustedProxies)
	}
	if c.BotScoreHeader != "X-Edge-Bot" {
		t.Errorf("BotScoreHeader = %q, want the policy file value", c.BotScoreHeader)
	}
	if c.ClientIPHeader != guard.DefaultClientIPHeader {
		t.Errorf("ClientIPHeader = %q, want the default to survive an omitted field", c.ClientIPHeader)
	}
	if c.RiskWeights.BotScore != 0.5 || c.RiskWeights.NoDeviceID != 0.05 {
		t.Errorf("RiskWeights = %+v", c.RiskWeights)
	}
	if c.RiskWeights.Reputation != 0.50 {
		t.Errorf("Reputation = %v, want the default to survive an omitted field", c.RiskWeights.Reputation)
	}

	login := c.Policies["login"]
	if login.IPPerMin != 7 {
		t.Errorf("login IPPerMin = %d, want 7", login.IPPerMin)
	}
	if login.ThrottleBackoff != 90*time.Second {
		t.Errorf("login ThrottleBackoff = %v, want 90s", login.ThrottleBackoff)
	}
	if login.IdentifierPerMin != 10 || login.BlockAt != 0.60 {
		t.Errorf("login partial override clobbered untouched fields: %+v", login)
	}
	if c.Policies["recovery"].IdentifierPerMin != 3 {
		t.Errorf("recovery IdentifierPerMin = %d, want the default 3", c.Policies["recovery"].IdentifierPerMin)
	}
}

func TestEnvOverridesPolicyFile(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", writePolicy(t, `{
	  "version": 1,
	  "networks": {"trusted_proxies": ["198.51.100.0/24"]},
	  "flows": {"login": {"ip_per_min": 7}}
	}`))
	t.Setenv("GUARD_FLOW_LOGIN_IP_PER_MIN", "13")
	t.Setenv("GUARD_TRUSTED_PROXY_CIDRS", "203.0.113.0/24")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Policies["login"].IPPerMin != 13 {
		t.Errorf("login IPPerMin = %d, want the env override 13", c.Policies["login"].IPPerMin)
	}
	if len(c.TrustedProxies) != 1 || c.TrustedProxies[0].String() != "203.0.113.0/24" {
		t.Errorf("TrustedProxies = %v, want the env override", c.TrustedProxies)
	}
}

func TestEmptyEnvVarDoesNotClearPolicyFileNetworks(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", writePolicy(t, `{
	  "version": 1,
	  "networks": {"trusted_proxies": ["198.51.100.0/24"]}
	}`))
	t.Setenv("GUARD_TRUSTED_PROXY_CIDRS", "")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.TrustedProxies) != 1 {
		t.Errorf("TrustedProxies = %v, want an empty env var to count as unset so it cannot silently widen who may set the client ip", c.TrustedProxies)
	}
}

func TestRiskWeightEnvOverrides(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", writePolicy(t, `{
	  "version": 1,
	  "risk_weights": {"bot_score": 0.5, "reputation": 0.1}
	}`))
	t.Setenv("GUARD_RISK_BOT_SCORE", "0.9")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.RiskWeights.BotScore != 0.9 {
		t.Errorf("BotScore = %v, want the env override 0.9", c.RiskWeights.BotScore)
	}
	if c.RiskWeights.Reputation != 0.1 {
		t.Errorf("Reputation = %v, want the policy file value 0.1", c.RiskWeights.Reputation)
	}
	if c.RiskWeights.NoDeviceID != 0.15 {
		t.Errorf("NoDeviceID = %v, want the built-in default 0.15", c.RiskWeights.NoDeviceID)
	}
}

func TestMalformedEnvValuesAreRejected(t *testing.T) {
	cases := map[string]string{
		"GUARD_IPV6_KEY_BITS":         "many",
		"GUARD_FAIL_CLOSED":           "yes-please",
		"GUARD_UPSTREAM_TIMEOUT":      "10 seconds",
		"GUARD_TRUSTED_PROXY_CIDRS":   "not-an-ip",
		"GUARD_RISK_BOT_SCORE":        "high",
		"GUARD_FLOW_LOGIN_IP_PER_MIN": "lots",
		"GUARD_REDIS_DB":              "default",
	}
	for key, val := range cases {
		t.Run(key, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv(key, val)
			if _, err := Load(); err == nil {
				t.Fatalf("expected an error for %s=%q", key, val)
			}
		})
	}
}

func TestCaptchaConfig(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		setBaseEnv(t)
		c, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if c.Captcha.Enabled() {
			t.Error("captcha should be off unless a provider is set")
		}
		if c.Captcha.PassTTL != 10*time.Minute || c.Captcha.PassMaxUses != 20 {
			t.Errorf("pass defaults = %v / %d", c.Captcha.PassTTL, c.Captcha.PassMaxUses)
		}
		if !c.Captcha.CookieSecure {
			t.Error("pass cookie must default to Secure")
		}
	})

	t.Run("provider requires a secret and site key", func(t *testing.T) {
		for _, missing := range []string{"GUARD_CAPTCHA_SECRET", "GUARD_CAPTCHA_SITE_KEY"} {
			setBaseEnv(t)
			t.Setenv("GUARD_CAPTCHA_PROVIDER", "turnstile")
			t.Setenv("GUARD_CAPTCHA_SECRET", "shh")
			t.Setenv("GUARD_CAPTCHA_SITE_KEY", "pub")
			t.Setenv(missing, "")
			if _, err := Load(); err == nil {
				t.Errorf("expected an error when %s is missing", missing)
			}
		}
	})

	t.Run("unknown provider needs an explicit verify url", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("GUARD_CAPTCHA_PROVIDER", "mystery")
		t.Setenv("GUARD_CAPTCHA_SECRET", "shh")
		t.Setenv("GUARD_CAPTCHA_SITE_KEY", "pub")
		if _, err := Load(); err == nil {
			t.Fatal("expected an error for an unknown provider")
		}

		t.Setenv("GUARD_CAPTCHA_VERIFY_URL", "https://captcha.internal/verify")
		if _, err := Load(); err != nil {
			t.Fatalf("an explicit verify url should be accepted: %v", err)
		}
	})

	t.Run("policy file configures the challenge, env supplies the secret", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("GUARD_POLICY_FILE", writePolicy(t, `{
		  "version": 1,
		  "challenge": {
		    "provider": "hcaptcha",
		    "site_key": "from-file",
		    "pass_ttl": "2m",
		    "pass_max_uses": 3,
		    "cookie_secure": false
		  }
		}`))
		t.Setenv("GUARD_CAPTCHA_SECRET", "from-env")

		c, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if c.Captcha.Provider != "hcaptcha" || c.Captcha.SiteKey != "from-file" {
			t.Errorf("captcha = %+v", c.Captcha)
		}
		if c.Captcha.PassTTL != 2*time.Minute || c.Captcha.PassMaxUses != 3 {
			t.Errorf("pass settings = %v / %d", c.Captcha.PassTTL, c.Captcha.PassMaxUses)
		}
		if c.Captcha.CookieSecure {
			t.Error("cookie_secure false in the file was ignored")
		}
	})

	t.Run("env overrides the policy file", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("GUARD_POLICY_FILE", writePolicy(t, `{
		  "version": 1,
		  "challenge": {"provider": "hcaptcha", "site_key": "from-file"}
		}`))
		t.Setenv("GUARD_CAPTCHA_SECRET", "from-env")
		t.Setenv("GUARD_CAPTCHA_PROVIDER", "turnstile")

		c, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if c.Captcha.Provider != "turnstile" {
			t.Errorf("provider = %q, want the env override", c.Captcha.Provider)
		}
	})

	t.Run("secret is rejected in the policy file", func(t *testing.T) {
		_, err := loadWithPolicy(t, `{"version": 1, "challenge": {"secret": "oops"}}`)
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("err = %v, secrets must not be loadable from a committed file", err)
		}
	})
}

func TestPolicyFileRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"missing version", `{"flows": {}}`, "version 0 unsupported"},
		{"future version", `{"version": 2}`, "version 2 unsupported"},
		{"unknown top-level field", `{"version": 1, "flowz": {}}`, "unknown field"},
		{"unknown flow field", `{"version": 1, "flows": {"login": {"ip_per_minute": 5}}}`, "unknown field"},
		{"unknown flow", `{"version": 1, "flows": {"lgoin": {"ip_per_min": 5}}}`, "unknown flow"},
		{"unprotected flow", `{"version": 1, "flows": {"logout": {"ip_per_min": 5}}}`, "unknown flow"},
		{"threshold above one", `{"version": 1, "flows": {"login": {"block_at": 1.5}}}`, "out of range"},
		{"negative limit", `{"version": 1, "flows": {"login": {"ip_per_min": -1}}}`, "must not be negative"},
		{"bad duration", `{"version": 1, "flows": {"login": {"throttle_backoff": "30 seconds"}}}`, "invalid duration"},
		{"numeric duration", `{"version": 1, "flows": {"login": {"throttle_backoff": 30}}}`, "duration string"},
		{"bad cidr", `{"version": 1, "networks": {"trusted_proxies": ["not-an-ip"]}}`, "not a CIDR"},
		{"risk out of range", `{"version": 1, "risk_weights": {"bot_score": 2}}`, "out of range"},
		{"zero body cap", `{"version": 1, "global": {"max_body_bytes": 0}}`, "must be positive"},
		{"trailing content", `{"version": 1}{"version": 1}`, "trailing content"},
		{"malformed json", `{"version": 1,}`, "parse"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadWithPolicy(t, tc.body)
			if err == nil {
				t.Fatalf("expected an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestPolicyFileThresholdOrderStillValidated(t *testing.T) {
	_, err := loadWithPolicy(t, `{
	  "version": 1,
	  "flows": {"login": {"challenge_at": 0.9, "block_at": 0.5}}
	}`)
	if err == nil {
		t.Fatal("expected an error when the challenge threshold exceeds the block threshold")
	}
}

func TestMissingPolicyFileIsAnError(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", filepath.Join(t.TempDir(), "absent.json"))
	if _, err := Load(); err == nil {
		t.Fatal("expected an error when the configured policy file does not exist")
	}
}

func TestNoPolicyFileKeepsDefaults(t *testing.T) {
	setBaseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.PolicyFile != "" {
		t.Errorf("PolicyFile = %q, want empty", c.PolicyFile)
	}
	if c.Policies["recovery"].IdentifierPerMin != 3 {
		t.Errorf("defaults not applied: %+v", c.Policies["recovery"])
	}
}

func TestShippedExamplePolicyMatchesDefaults(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_POLICY_FILE", "../../policy.example.json")
	withFile, err := Load()
	if err != nil {
		t.Fatalf("Load with policy.example.json: %v", err)
	}

	t.Setenv("GUARD_POLICY_FILE", "")
	t.Setenv("GUARD_TRUSTED_PROXY_CIDRS", "10.0.0.0/8")
	builtin, err := Load()
	if err != nil {
		t.Fatalf("Load without a policy file: %v", err)
	}

	for flow, want := range builtin.Policies {
		if got := withFile.Policies[flow]; got != want {
			t.Errorf("flow %s: example file = %+v, built-in defaults = %+v", flow, got, want)
		}
	}
	if withFile.RiskWeights != builtin.RiskWeights {
		t.Errorf("risk weights: example file = %+v, built-in = %+v", withFile.RiskWeights, builtin.RiskWeights)
	}
	if withFile.MaxBodyBytes != builtin.MaxBodyBytes || withFile.IPv6KeyBits != builtin.IPv6KeyBits {
		t.Error("example file global section drifted from the built-in defaults")
	}
}
