package main

import (
	"context"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/fastworkco/auth-guard/internal/config"
	"github.com/fastworkco/auth-guard/internal/postgres"
)

const (
	migrateTimeout = 60 * time.Second
	reapTimeout    = 5 * time.Minute
)

func runMigrate() error {
	cfg, logger, err := loadForMaintenance()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), migrateTimeout)
	defer cancel()

	pg, err := postgres.Open(ctx, postgres.Options{
		DSN:            cfg.Postgres.DSN,
		MaxConns:       cfg.Postgres.MaxConns,
		ConnectTimeout: cfg.Postgres.ConnectTimeout,
		Migrate:        true,
	})
	if err != nil {
		return err
	}
	defer pg.Close()

	version, err := pg.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	logger.Info("schema up to date", zap.Int64("version", version))
	return nil
}

func runReapOnce() error {
	cfg, logger, err := loadForMaintenance()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), reapTimeout)
	defer cancel()

	pg, err := postgres.Open(ctx, postgres.Options{
		DSN:            cfg.Postgres.DSN,
		MaxConns:       cfg.Postgres.MaxConns,
		ConnectTimeout: cfg.Postgres.ConnectTimeout,
	})
	if err != nil {
		return err
	}
	defer pg.Close()

	rep := postgres.NewReputation(pg, postgres.ReputationOptions{
		Window:    cfg.Postgres.ReputationWindow,
		Retention: cfg.Postgres.Retention,
		Logger:    logger,
	})
	defer rep.Close()

	deleted, err := rep.Reap(ctx)
	if err != nil {
		return err
	}
	logger.Info("reaped stale reputation rows",
		zap.Int64("rows", deleted), zap.String("retention", rep.Retention().String()))
	return nil
}

func startReaper(ctx context.Context, rep *postgres.Reputation, every time.Duration, logger *zap.Logger) func() {
	reapCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-reapCtx.Done():
				return
			case <-t.C:
				runCtx, runCancel := context.WithTimeout(reapCtx, reapTimeout)
				deleted, err := rep.Reap(runCtx)
				runCancel()
				switch {
				case err != nil && reapCtx.Err() == nil:
					logger.Warn("reaping stale reputation rows failed", zap.Error(err))
				case err == nil && deleted > 0:
					logger.Info("reaped stale reputation rows", zap.Int64("rows", deleted))
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func loadForMaintenance() (config.Config, *zap.Logger, error) {
	cfg, err := config.Load()
	if err != nil {
		return cfg, nil, err
	}
	logger := newLogger(cfg.LogLevel)
	zap.ReplaceGlobals(logger)

	if !cfg.Postgres.Enabled() {
		return cfg, logger, errors.New("config: GUARD_POSTGRES_DSN is required for maintenance commands")
	}
	return cfg, logger, nil
}
