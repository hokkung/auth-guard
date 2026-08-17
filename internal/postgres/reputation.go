package postgres

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/fastworkco/auth-guard/internal/guard"
)

const (
	defaultReputationWindow     = time.Hour
	defaultReputationMinSamples = 5
	defaultReputationCacheTTL   = 10 * time.Second
	defaultWriteBuffer          = 2048
	defaultRetention            = 30 * 24 * time.Hour
	defaultReapInterval         = time.Hour
	reapBatchSize               = 10_000
)

type ReputationOptions struct {
	Window       time.Duration
	MinSamples   int64
	CacheTTL     time.Duration
	BufferSize   int
	Retention    time.Duration
	ReapInterval time.Duration
	Logger       Logger
}

type Logger interface {
	Warn(msg string, fields ...zap.Field)
}

type nopLogger struct{}

func (nopLogger) Warn(string, ...zap.Field) {}

type Reputation struct {
	store      *Store
	window     time.Duration
	minSamples int64
	cacheTTL   time.Duration
	retention  time.Duration
	log        Logger

	queue chan guard.Attempt
	done  chan struct{}
	once  sync.Once

	mu    sync.RWMutex
	cache map[string]cachedScore
}

type cachedScore struct {
	score     float64
	expiresAt time.Time
}

func NewReputation(s *Store, opts ReputationOptions) *Reputation {
	if opts.Window <= 0 {
		opts.Window = defaultReputationWindow
	}
	if opts.MinSamples <= 0 {
		opts.MinSamples = defaultReputationMinSamples
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = defaultReputationCacheTTL
	}
	if opts.BufferSize <= 0 {
		opts.BufferSize = defaultWriteBuffer
	}
	if opts.Retention <= 0 {
		opts.Retention = defaultRetention
	}
	if opts.ReapInterval <= 0 {
		opts.ReapInterval = defaultReapInterval
	}
	if opts.Retention < opts.Window {
		opts.Retention = opts.Window
	}
	if opts.Logger == nil {
		opts.Logger = nopLogger{}
	}

	r := &Reputation{
		store:      s,
		window:     opts.Window,
		minSamples: opts.MinSamples,
		cacheTTL:   opts.CacheTTL,
		retention:  opts.Retention,
		log:        opts.Logger,
		queue:      make(chan guard.Attempt, opts.BufferSize),
		done:       make(chan struct{}),
		cache:      map[string]cachedScore{},
	}
	go r.writeLoop()
	return r
}

func (r *Reputation) Retention() time.Duration {
	return r.retention
}

func (r *Reputation) Reap(ctx context.Context) (int64, error) {
	var total int64
	for {
		tag, err := r.store.pool.Exec(ctx, `
			delete from identity_reputation
			where identifier_key in (
				select identifier_key from identity_reputation
				where updated_at < now() - $1::interval
				limit $2
			)
		`, r.retention, reapBatchSize)
		if err != nil {
			return total, fmt.Errorf("postgres: reap reputation: %w", err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < reapBatchSize {
			return total, nil
		}
	}
}

func (r *Reputation) RecordAttempt(_ context.Context, a guard.Attempt) error {
	if a.IdentifierKey == "" || a.Result == guard.AttemptUnknown {
		return nil
	}
	select {
	case r.queue <- a:
	default:
		r.log.Warn("reputation write buffer full, dropping attempt")
	}
	return nil
}

func (r *Reputation) writeLoop() {
	defer close(r.done)
	for a := range r.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := r.persist(ctx, a); err != nil {
			r.log.Warn("persisting attempt failed", zap.Error(err))
		}
		cancel()
		r.invalidate(a.IdentifierKey)
	}
}

func (r *Reputation) persist(ctx context.Context, a guard.Attempt) error {
	failed := 0
	if a.Result == guard.AttemptFailed {
		failed = 1
	}
	var ip *string
	if a.IP.IsValid() {
		s := a.IP.String()
		ip = &s
	}

	_, err := r.store.pool.Exec(ctx, `
		insert into identity_reputation (identifier_key, window_start, attempts, failures, last_ip, updated_at)
		values ($1, now(), 1, $2, $3, now())
		on conflict (identifier_key) do update set
			window_start = case
				when identity_reputation.window_start < now() - $4::interval then now()
				else identity_reputation.window_start
			end,
			attempts = case
				when identity_reputation.window_start < now() - $4::interval then 1
				else identity_reputation.attempts + 1
			end,
			failures = case
				when identity_reputation.window_start < now() - $4::interval then $2
				else identity_reputation.failures + $2
			end,
			last_ip = coalesce($3, identity_reputation.last_ip),
			updated_at = now()
	`, a.IdentifierKey, failed, ip, r.window)
	if err != nil {
		return fmt.Errorf("postgres: record attempt: %w", err)
	}
	return nil
}

func (r *Reputation) IdentifierScore(ctx context.Context, identifierKey string) (float64, error) {
	if identifierKey == "" {
		return 0, nil
	}
	if score, ok := r.cached(identifierKey); ok {
		return score, nil
	}

	var attempts, failures int64
	err := r.store.pool.QueryRow(ctx, `
		select attempts, failures
		from identity_reputation
		where identifier_key = $1 and window_start >= now() - $2::interval
	`, identifierKey, r.window).Scan(&attempts, &failures)
	switch {
	case isNoRows(err):
		r.put(identifierKey, 0)
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("postgres: reputation lookup: %w", err)
	}

	score := ratio(attempts, failures, r.minSamples)
	r.put(identifierKey, score)
	return score, nil
}

func ratio(attempts, failures, minSamples int64) float64 {
	if attempts < minSamples || attempts <= 0 {
		return 0
	}
	s := float64(failures) / float64(attempts)
	switch {
	case s < 0:
		return 0
	case s > 1:
		return 1
	default:
		return s
	}
}

func (r *Reputation) cached(key string) (float64, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.cache[key]
	if !ok || time.Now().After(c.expiresAt) {
		return 0, false
	}
	return c.score, true
}

func (r *Reputation) put(key string, score float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) > 100_000 {
		r.cache = map[string]cachedScore{}
	}
	r.cache[key] = cachedScore{score: score, expiresAt: time.Now().Add(r.cacheTTL)}
}

func (r *Reputation) invalidate(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cache, key)
}

func (r *Reputation) Close() {
	r.once.Do(func() {
		close(r.queue)
		<-r.done
	})
}
