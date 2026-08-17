package captcha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	ProviderTurnstile = "turnstile"
	ProviderHCaptcha  = "hcaptcha"
	ProviderRecaptcha = "recaptcha"

	maxResponseBytes = 32 << 10
)

var verifyURLs = map[string]string{
	ProviderTurnstile: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
	ProviderHCaptcha:  "https://api.hcaptcha.com/siteverify",
	ProviderRecaptcha: "https://www.google.com/recaptcha/api/siteverify",
}

func Providers() []string {
	return []string{ProviderTurnstile, ProviderHCaptcha, ProviderRecaptcha}
}

func VerifyURL(provider string) (string, bool) {
	u, ok := verifyURLs[provider]
	return u, ok
}

type Options struct {
	Provider  string
	Secret    string
	VerifyURL string
	Timeout   time.Duration
	Client    *http.Client
}

type Verifier struct {
	provider  string
	secret    string
	verifyURL string
	client    *http.Client
}

func New(opts Options) (*Verifier, error) {
	provider := strings.ToLower(strings.TrimSpace(opts.Provider))
	if provider == "" {
		return nil, errors.New("captcha: provider is required")
	}
	verifyURL := strings.TrimSpace(opts.VerifyURL)
	if verifyURL == "" {
		known, ok := VerifyURL(provider)
		if !ok {
			return nil, fmt.Errorf("captcha: unknown provider %q, want one of %v or an explicit verify url", provider, Providers())
		}
		verifyURL = known
	}
	if _, err := url.Parse(verifyURL); err != nil {
		return nil, fmt.Errorf("captcha: parse verify url: %w", err)
	}
	if opts.Secret == "" {
		return nil, errors.New("captcha: secret is required")
	}

	client := opts.Client
	if client == nil {
		timeout := opts.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}
	return &Verifier{provider: provider, secret: opts.Secret, verifyURL: verifyURL, client: client}, nil
}

func (v *Verifier) Provider() string {
	return v.provider
}

type siteverifyResponse struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
}

func (v *Verifier) Verify(ctx context.Context, token string, ip netip.Addr) (bool, error) {
	if token == "" {
		return false, nil
	}
	form := url.Values{}
	form.Set("secret", v.secret)
	form.Set("response", token)
	if ip.IsValid() {
		form.Set("remoteip", ip.String())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return false, fmt.Errorf("captcha: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("captcha: %s siteverify: %w", v.provider, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("captcha: %s siteverify returned %s", v.provider, resp.Status)
	}

	var out siteverifyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&out); err != nil {
		return false, fmt.Errorf("captcha: decode %s siteverify response: %w", v.provider, err)
	}
	if !out.Success && containsConfigError(out.ErrorCodes) {
		return false, fmt.Errorf("captcha: %s siteverify rejected the configuration: %v", v.provider, out.ErrorCodes)
	}
	return out.Success, nil
}

func containsConfigError(codes []string) bool {
	for _, c := range codes {
		switch c {
		case "missing-input-secret", "invalid-input-secret", "bad-request", "invalid-keys":
			return true
		}
	}
	return false
}
