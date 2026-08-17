package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/fastworkco/auth-guard/internal/config"
	"github.com/fastworkco/auth-guard/internal/guard"
)

const (
	maxRequestBytes   = 8 << 20
	maxHeaderBytes    = 16 << 10
	readHeaderTimeout = 5 * time.Second
	outcomeBuffer     = 4096
)

func run(validateOnly, reap bool) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := newLogger(cfg.LogLevel)
	zap.ReplaceGlobals(logger)
	defer func() { _ = logger.Sync() }()
	logEffectivePolicy(logger, cfg)

	if validateOnly {
		logger.Info("configuration valid")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deps, err := openDependencies(ctx, cfg, reap, logger)
	if err != nil {
		return err
	}
	defer deps.close()

	outcomes, outcomesDone := startOutcomeLog(logger)

	proxy, err := guard.New(guard.Options{
		KratosPublicURL: cfg.KratosPublicURL,
		Velocity:        deps.velocity,
		Blocklist:       deps.blocklist,
		Reputation:      deps.reputation,
		AttemptRecorder: deps.recorder,
		Challenger:      deps.challenger,
		Challenge: guard.ChallengeConfig{
			Provider:     cfg.Captcha.Provider,
			SiteKey:      cfg.Captcha.SiteKey,
			PassTTL:      cfg.Captcha.PassTTL,
			PassMaxUses:  cfg.Captcha.PassMaxUses,
			CookieName:   cfg.Captcha.CookieName,
			CookieSecure: cfg.Captcha.CookieSecure,
		},
		Policies:         cfg.Policies,
		RiskWeights:      &cfg.RiskWeights,
		TrustedProxies:   cfg.TrustedProxies,
		ClientIPHeader:   cfg.ClientIPHeader,
		BotScoreHeader:   cfg.BotScoreHeader,
		IdentifierPepper: cfg.IdentifierPepper,
		MaxBodyBytes:     cfg.MaxBodyBytes,
		UpstreamTimeout:  cfg.UpstreamTimeout,
		IPv6KeyBits:      cfg.IPv6KeyBits,
		FailClosed:       cfg.FailClosed,
		Outcomes:         outcomes,
		Logger:           logger,
	})
	if err != nil {
		close(outcomes)
		<-outcomesDone
		return err
	}

	public := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           http.MaxBytesHandler(proxy, maxRequestBytes),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          errorLog(logger),
	}
	admin := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           adminMux(),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}

	errs := make(chan error, 2)
	go func() { errs <- serve(public, "public", cfg.ListenAddr, logger) }()
	if cfg.AdminAddr != "" {
		go func() { errs <- serve(admin, "admin", cfg.AdminAddr, logger) }()
	}

	select {
	case err := <-errs:
		stop()
		shutdown(cfg.ShutdownTimeout, public, admin)
		close(outcomes)
		<-outcomesDone
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdown(cfg.ShutdownTimeout, public, admin)
		close(outcomes)
		<-outcomesDone
		return nil
	}
}

func startOutcomeLog(logger *zap.Logger) (chan guard.Outcome, chan struct{}) {
	outcomes := make(chan guard.Outcome, outcomeBuffer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for o := range outcomes {
			logger.Info("decision",
				zap.String("action", o.Decision.Action.String()),
				zap.String("reason", o.Decision.Reason),
				zap.Float64("score", o.Decision.Score),
				zap.String("flow", string(o.Signals.FlowType)),
				zap.String("method", o.Signals.Method),
				zap.String("path", o.Signals.Path),
				zap.String("ip", o.Signals.IP.String()),
				zap.String("identifier_key", o.Signals.IdentifierKey),
				zap.Bool("bot_scored", o.Signals.BotScored),
				zap.Int("bot_score", o.Signals.BotScore),
				zap.Time("at", o.At),
			)
		}
	}()
	return outcomes, done
}

func serve(s *http.Server, name, addr string, logger *zap.Logger) error {
	logger.Info("listening", zap.String("server", name), zap.String("addr", addr))
	if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func errorLog(logger *zap.Logger) *log.Logger {
	l, err := zap.NewStdLogAt(logger, zapcore.WarnLevel)
	if err != nil {
		return nil
	}
	return l
}

func shutdown(timeout time.Duration, servers ...*http.Server) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(ctx)
	}
}

func adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
	})
	return mux
}
