package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/fastworkco/auth-guard/internal/guard"
)

const (
	defaultBlocklistRefresh = 30 * time.Second
	blocklistReloadTimeout  = 5 * time.Second
)

func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}

type BlocklistOptions struct {
	Refresh time.Duration
	Logger  Logger
}

type Blocklist struct {
	store   *Store
	refresh time.Duration
	log     Logger

	snapshot atomic.Pointer[blockSnapshot]
	cancel   context.CancelFunc
	done     chan struct{}
	once     sync.Once
}

type blockSnapshot struct {
	identifiers map[string]string
	loadedAt    time.Time
}

func NewBlocklist(ctx context.Context, s *Store, opts BlocklistOptions) (*Blocklist, error) {
	if opts.Refresh <= 0 {
		opts.Refresh = defaultBlocklistRefresh
	}
	if opts.Logger == nil {
		opts.Logger = nopLogger{}
	}

	b := &Blocklist{store: s, refresh: opts.Refresh, log: opts.Logger, done: make(chan struct{})}
	if err := b.Reload(ctx); err != nil {
		return nil, err
	}

	loopCtx, cancel := context.WithCancel(ctx)
	b.cancel = cancel
	go b.refreshLoop(loopCtx)
	return b, nil
}

func (b *Blocklist) refreshLoop(ctx context.Context) {
	defer close(b.done)
	t := time.NewTicker(b.refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			reloadCtx, cancel := context.WithTimeout(ctx, blocklistReloadTimeout)
			err := b.Reload(reloadCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				b.log.Warn("blocklist refresh failed, keeping the previous snapshot", zap.Error(err))
			}
		}
	}
}

func (b *Blocklist) Reload(ctx context.Context) error {
	snap := &blockSnapshot{
		identifiers: map[string]string{},
		loadedAt:    time.Now(),
	}

	rows, err := b.store.pool.Query(ctx, `
		select identifier_key, reason
		from blocked_identifiers
		where expires_at is null or expires_at > now()
	`)
	if err != nil {
		return fmt.Errorf("postgres: load blocked identifiers: %w", err)
	}
	for rows.Next() {
		var key, reason string
		if err := rows.Scan(&key, &reason); err != nil {
			rows.Close()
			return fmt.Errorf("postgres: scan blocked identifier: %w", err)
		}
		snap.identifiers[key] = reason
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("postgres: read blocked identifiers: %w", err)
	}

	b.snapshot.Store(snap)
	return nil
}

func (b *Blocklist) Contains(_ context.Context, s guard.Signals) (bool, string, error) {
	snap := b.snapshot.Load()
	if snap == nil {
		return false, "", nil
	}
	if s.IdentifierKey != "" {
		if reason, ok := snap.identifiers[s.IdentifierKey]; ok {
			return true, blockReason(reason, "identifier_blocklisted"), nil
		}
	}
	return false, "", nil
}

func blockReason(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return fallback + ":" + reason
}

func (b *Blocklist) Stats() (identifiers int, loadedAt time.Time) {
	snap := b.snapshot.Load()
	if snap == nil {
		return 0, time.Time{}
	}
	return len(snap.identifiers), snap.loadedAt
}

func (b *Blocklist) BlockIdentifier(ctx context.Context, identifierKey, reason, note string, expiresAt *time.Time) error {
	_, err := b.store.pool.Exec(ctx, `
		insert into blocked_identifiers (identifier_key, reason, note, expires_at)
		values ($1, coalesce(nullif($2, ''), 'manual'), nullif($3, ''), $4)
		on conflict (identifier_key) do update set
			reason = excluded.reason, note = excluded.note, expires_at = excluded.expires_at
	`, identifierKey, reason, note, expiresAt)
	if err != nil {
		return fmt.Errorf("postgres: block identifier: %w", err)
	}
	return b.Reload(ctx)
}

func (b *Blocklist) UnblockIdentifier(ctx context.Context, identifierKey string) error {
	if _, err := b.store.pool.Exec(ctx,
		`delete from blocked_identifiers where identifier_key = $1`, identifierKey); err != nil {
		return fmt.Errorf("postgres: unblock identifier: %w", err)
	}
	return b.Reload(ctx)
}

func (b *Blocklist) Close() {
	b.once.Do(func() {
		b.cancel()
		<-b.done
	})
}
