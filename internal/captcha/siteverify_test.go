package captcha

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func verifierFor(t *testing.T, handler http.HandlerFunc) *Verifier {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	v, err := New(Options{Provider: ProviderTurnstile, Secret: "secret-key", VerifyURL: srv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v
}

func TestVerifySendsSecretTokenAndRemoteIP(t *testing.T) {
	var got url.Values
	v := verifierFor(t, func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		got = r.PostForm
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	ok, err := v.Verify(context.Background(), "client-token", netip.MustParseAddr("203.0.113.7"))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !ok {
		t.Fatal("Verify = false, want true")
	}
	if got.Get("secret") != "secret-key" {
		t.Errorf("secret = %q", got.Get("secret"))
	}
	if got.Get("response") != "client-token" {
		t.Errorf("response = %q", got.Get("response"))
	}
	if got.Get("remoteip") != "203.0.113.7" {
		t.Errorf("remoteip = %q", got.Get("remoteip"))
	}
}

func TestVerifyOmitsRemoteIPWhenUnknown(t *testing.T) {
	var got url.Values
	v := verifierFor(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		got = r.PostForm
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	if _, err := v.Verify(context.Background(), "client-token", netip.Addr{}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if _, present := got["remoteip"]; present {
		t.Error("remoteip sent for an invalid address")
	}
}

func TestVerifyFalseOnUnsuccessfulToken(t *testing.T) {
	v := verifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":false,"error-codes":["invalid-input-response"]}`))
	})

	ok, err := v.Verify(context.Background(), "stale-token", netip.Addr{})
	if err != nil {
		t.Fatalf("a rejected token is not an error: %v", err)
	}
	if ok {
		t.Fatal("Verify = true for a rejected token")
	}
}

func TestVerifySurfacesConfigurationErrors(t *testing.T) {
	for _, code := range []string{"invalid-input-secret", "missing-input-secret", "bad-request"} {
		t.Run(code, func(t *testing.T) {
			v := verifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"success":false,"error-codes":["` + code + `"]}`))
			})
			if _, err := v.Verify(context.Background(), "token", netip.Addr{}); err == nil {
				t.Fatalf("expected an error for %s so a misconfigured secret is not silently treated as a bot", code)
			}
		})
	}
}

func TestVerifyErrorsOnBadUpstream(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"non-200": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"garbage": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			v := verifierFor(t, h)
			if _, err := v.Verify(context.Background(), "token", netip.Addr{}); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestVerifyEmptyTokenSkipsTheProvider(t *testing.T) {
	calls := 0
	v := verifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	ok, err := v.Verify(context.Background(), "", netip.Addr{})
	if err != nil || ok {
		t.Fatalf("Verify(empty) = %v, %v", ok, err)
	}
	if calls != 0 {
		t.Fatal("empty token still called the provider")
	}
}

func TestVerifyHonoursContextCancellation(t *testing.T) {
	v := verifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"success":true}`))
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := v.Verify(ctx, "token", netip.Addr{}); err == nil {
		t.Fatal("expected the request deadline to surface as an error")
	}
}

func TestNewResolvesKnownProviders(t *testing.T) {
	for _, provider := range Providers() {
		v, err := New(Options{Provider: provider, Secret: "s"})
		if err != nil {
			t.Fatalf("New(%s): %v", provider, err)
		}
		want, _ := VerifyURL(provider)
		if v.verifyURL != want {
			t.Errorf("%s verify url = %q, want %q", provider, v.verifyURL, want)
		}
	}
}

func TestNewNormalisesProviderCase(t *testing.T) {
	v, err := New(Options{Provider: "  TurnStile ", Secret: "s"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if v.Provider() != ProviderTurnstile {
		t.Fatalf("Provider() = %q", v.Provider())
	}
}

func TestNewRejectsBadOptions(t *testing.T) {
	cases := map[string]Options{
		"no provider":                    {Secret: "s"},
		"no secret":                      {Provider: ProviderTurnstile},
		"unknown provider without a url": {Provider: "mystery", Secret: "s"},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(opts); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNewAllowsUnknownProviderWithExplicitURL(t *testing.T) {
	v, err := New(Options{Provider: "in-house", Secret: "s", VerifyURL: "https://captcha.internal/verify"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if v.Provider() != "in-house" {
		t.Fatalf("Provider() = %q", v.Provider())
	}
}

func TestSecretNeverAppearsInErrors(t *testing.T) {
	v := verifierFor(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	_, err := v.Verify(context.Background(), "token", netip.Addr{})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "secret-key") {
		t.Fatalf("error leaked the secret: %v", err)
	}
}
