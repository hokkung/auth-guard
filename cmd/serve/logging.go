package main

import (
	"os"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/fastworkco/auth-guard/internal/config"
	"github.com/fastworkco/auth-guard/internal/guard"
)

func newLogger(level string) *zap.Logger {
	lvl, err := zapcore.ParseLevel(level)
	if err != nil {
		lvl = zapcore.InfoLevel
	}
	encCfg := zap.NewProductionEncoderConfig()
	encCfg.TimeKey = "time"
	encCfg.EncodeTime = zapcore.RFC3339NanoTimeEncoder
	core := zapcore.NewCore(zapcore.NewJSONEncoder(encCfg), zapcore.Lock(os.Stdout), lvl)
	return zap.New(core, zap.ErrorOutput(zapcore.Lock(os.Stderr)))
}

func logEffectivePolicy(logger *zap.Logger, cfg config.Config) {
	source := cfg.PolicyFile
	if source == "" {
		source = "built-in defaults"
	}
	logger.Info("policy loaded",
		zap.String("source", source),
		zap.Bool("fail_closed", cfg.FailClosed),
		zap.Int("trusted_proxies", len(cfg.TrustedProxies)),
		zap.String("client_ip_header", cfg.ClientIPHeader),
		zap.String("bot_score_header", cfg.BotScoreHeader),
	)
	logger.Info("risk weights",
		zap.Float64("bot_score", cfg.RiskWeights.BotScore),
		zap.Float64("no_device_id", cfg.RiskWeights.NoDeviceID),
		zap.Float64("reputation", cfg.RiskWeights.Reputation),
	)
	for _, flow := range []guard.FlowType{
		guard.FlowLogin, guard.FlowRegistration, guard.FlowRecovery,
		guard.FlowVerification, guard.FlowSettings,
	} {
		p := cfg.Policies[flow]
		logger.Info("flow policy",
			zap.String("flow", string(flow)),
			zap.Int64("ip_per_min", p.IPPerMin),
			zap.Int64("identifier_per_min", p.IdentifierPerMin),
			zap.Float64("challenge_at", p.ChallengeAt),
			zap.Float64("block_at", p.BlockAt),
			zap.String("throttle_backoff", p.ThrottleBackoff.String()),
		)
	}
}
