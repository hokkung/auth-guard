package main

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/fastworkco/auth-guard/internal/captcha"
	"github.com/fastworkco/auth-guard/internal/config"
	"github.com/fastworkco/auth-guard/internal/guard"
	"github.com/fastworkco/auth-guard/internal/postgres"
	"github.com/fastworkco/auth-guard/internal/redisstore"
)

type dependencies struct {
	velocity   guard.VelocityStore
	blocklist  guard.Blocklist
	reputation guard.Reputation
	recorder   guard.AttemptRecorder
	challenger guard.Challenger

	closers []func()
}

func (d *dependencies) onClose(f func()) {
	d.closers = append(d.closers, f)
}

func (d *dependencies) close() {
	for i := len(d.closers) - 1; i >= 0; i-- {
		d.closers[i]()
	}
}

func openDependencies(ctx context.Context, cfg config.Config, reap bool, logger *zap.Logger) (*dependencies, error) {
	d := &dependencies{}

	velocity, closeVelocity, err := newVelocityStore(ctx, cfg, logger)
	if err != nil {
		return nil, err
	}
	d.velocity = velocity
	d.onClose(closeVelocity)

	if err := d.openPostgres(ctx, cfg, reap, logger); err != nil {
		d.close()
		return nil, err
	}

	challenger, err := newChallenger(cfg, logger)
	if err != nil {
		d.close()
		return nil, err
	}
	d.challenger = challenger

	return d, nil
}

func (d *dependencies) openPostgres(
	ctx context.Context,
	cfg config.Config,
	reap bool,
	logger *zap.Logger,
) error {
	if !cfg.Postgres.Enabled() {
		logger.Warn("no postgres configured, reputation stays at zero and identifier bans are unavailable")
		return nil
	}

	pg, err := postgres.Open(ctx, postgres.Options{
		DSN:            cfg.Postgres.DSN,
		MaxConns:       cfg.Postgres.MaxConns,
		MinConns:       cfg.Postgres.MinConns,
		ConnectTimeout: cfg.Postgres.ConnectTimeout,
		Migrate:        cfg.Postgres.Migrate,
	})
	if err != nil {
		return err
	}
	d.onClose(pg.Close)

	version, err := pg.SchemaVersion(ctx)
	if err != nil {
		return err
	}

	rep := postgres.NewReputation(pg, postgres.ReputationOptions{
		Window:     cfg.Postgres.ReputationWindow,
		MinSamples: cfg.Postgres.ReputationSamples,
		CacheTTL:   cfg.Postgres.ReputationCache,
		Retention:  cfg.Postgres.Retention,
		Logger:     logger,
	})
	d.onClose(rep.Close)
	d.reputation, d.recorder = rep, rep

	if reap {
		d.onClose(startReaper(ctx, rep, cfg.Postgres.ReapInterval, logger))
	} else {
		logger.Info("in-process reaper disabled, run auth-guard -reap-now on a schedule")
	}

	blocklist, err := postgres.NewBlocklist(ctx, pg, postgres.BlocklistOptions{
		Refresh: cfg.Postgres.BlocklistRefresh,
		Logger:  logger,
	})
	if err != nil {
		return err
	}
	d.onClose(blocklist.Close)
	d.blocklist = blocklist

	identifiers, _ := blocklist.Stats()
	logger.Info("postgres ready",
		zap.Int64("schema_version", version),
		zap.String("reputation_window", cfg.Postgres.ReputationWindow.String()),
		zap.Int64("reputation_min_samples", cfg.Postgres.ReputationSamples),
		zap.String("retention", cfg.Postgres.Retention.String()),
		zap.Int("blocked_identifiers", identifiers),
		zap.String("blocklist_refresh", cfg.Postgres.BlocklistRefresh.String()),
	)
	return nil
}

func newChallenger(cfg config.Config, logger *zap.Logger) (guard.Challenger, error) {
	if !cfg.Captcha.Enabled() {
		logger.Warn("no captcha provider configured, CHALLENGE decisions reject without a way to recover")
		return nil, nil
	}
	v, err := captcha.New(captcha.Options{
		Provider:  cfg.Captcha.Provider,
		Secret:    cfg.Captcha.Secret,
		VerifyURL: cfg.Captcha.VerifyURL,
		Timeout:   cfg.Captcha.Timeout,
	})
	if err != nil {
		return nil, err
	}
	logger.Info("captcha challenge ready",
		zap.String("provider", v.Provider()),
		zap.String("pass_ttl", cfg.Captcha.PassTTL.String()),
		zap.Int64("pass_max_uses", cfg.Captcha.PassMaxUses),
		zap.String("cookie", cfg.Captcha.CookieName),
		zap.Bool("cookie_secure", cfg.Captcha.CookieSecure),
	)
	return v, nil
}

func newVelocityStore(ctx context.Context, cfg config.Config, logger *zap.Logger) (guard.VelocityStore, func(), error) {
	if !cfg.Redis.Enabled() {
		logger.Warn("no redis configured, using in-memory velocity store (per-instance limits only)")
		store := guard.NewMemoryVelocityStore()
		reaperCtx, cancel := context.WithCancel(ctx)
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-reaperCtx.Done():
					return
				case <-t.C:
					store.Reap(5 * time.Minute)
				}
			}
		}()
		return store, cancel, nil
	}

	rdb := newRedisClient(cfg.Redis)
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		_ = rdb.Close()
		return nil, func() {}, err
	}
	if cfg.Redis.UsesSentinel() {
		logger.Info("velocity store ready",
			zap.String("backend", "redis-sentinel"),
			zap.String("master", cfg.Redis.MasterName),
			zap.Strings("sentinels", cfg.Redis.SentinelAddrs))
	} else {
		logger.Info("velocity store ready", zap.String("backend", "redis"), zap.String("addr", cfg.Redis.Addr))
	}
	return redisstore.NewVelocityStore(rdb, cfg.Redis.KeyPrefix), func() { _ = rdb.Close() }, nil
}

func newRedisClient(cfg config.RedisConfig) *redis.Client {
	if cfg.UsesSentinel() {
		return redis.NewFailoverClient(&redis.FailoverOptions{
			MasterName:       cfg.MasterName,
			SentinelAddrs:    cfg.SentinelAddrs,
			SentinelUsername: cfg.SentinelUsername,
			SentinelPassword: cfg.SentinelPassword,
			Username:         cfg.Username,
			Password:         cfg.Password,
			DB:               cfg.DB,
			RouteByLatency:   cfg.RouteByLatency,
			DialTimeout:      2 * time.Second,
			ReadTimeout:      500 * time.Millisecond,
			WriteTimeout:     500 * time.Millisecond,
			PoolSize:         64,
			MaxRetries:       2,
			MinRetryBackoff:  8 * time.Millisecond,
			MaxRetryBackoff:  64 * time.Millisecond,
		})
	}
	return redis.NewClient(&redis.Options{
		Addr:            cfg.Addr,
		Username:        cfg.Username,
		Password:        cfg.Password,
		DB:              cfg.DB,
		DialTimeout:     2 * time.Second,
		ReadTimeout:     500 * time.Millisecond,
		WriteTimeout:    500 * time.Millisecond,
		PoolSize:        64,
		MaxRetries:      2,
		MinRetryBackoff: 8 * time.Millisecond,
		MaxRetryBackoff: 64 * time.Millisecond,
	})
}
