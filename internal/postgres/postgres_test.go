package postgres

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fastworkco/auth-guard/internal/guard"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("GUARD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set GUARD_TEST_POSTGRES_DSN to run postgres integration tests, or use: make test-integration")
	}

	ctx := context.Background()
	s, err := Open(ctx, Options{DSN: dsn, Migrate: true, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)

	for _, table := range []string{"identity_reputation", "blocked_identifiers"} {
		if _, err := s.pool.Exec(ctx, "truncate "+table); err != nil {
			t.Fatalf("truncate %s: %v", table, err)
		}
	}
	return s
}

func drain(t *testing.T, r *Reputation) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(r.queue) == 0 {
			time.Sleep(50 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("write queue did not drain")
}

func attempt(key string, result guard.AttemptResult) guard.Attempt {
	return guard.Attempt{
		IdentifierKey: key,
		Flow:          guard.FlowLogin,
		IP:            netip.MustParseAddr("203.0.113.5"),
		Result:        result,
		At:            time.Now(),
	}
}

var latestMigration = func() int64 {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		panic(err)
	}
	var latest int64
	for _, e := range entries {
		v, err := strconv.ParseInt(strings.SplitN(e.Name(), "_", 2)[0], 10, 64)
		if err != nil {
			panic(fmt.Sprintf("migration %q must start with a numeric version", e.Name()))
		}
		if v > latest {
			latest = v
		}
	}
	return latest
}()

func TestMigrateIsIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	for range 3 {
		if err := s.migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	v, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if v != latestMigration {
		t.Fatalf("schema version = %d, want %d", v, latestMigration)
	}
}

func TestReputationScoresFailureRatio(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{MinSamples: 5, CacheTTL: time.Nanosecond})
	t.Cleanup(r.Close)

	for range 8 {
		if err := r.RecordAttempt(ctx, attempt("victim", guard.AttemptFailed)); err != nil {
			t.Fatalf("RecordAttempt: %v", err)
		}
	}
	for range 2 {
		if err := r.RecordAttempt(ctx, attempt("victim", guard.AttemptSucceeded)); err != nil {
			t.Fatalf("RecordAttempt: %v", err)
		}
	}
	drain(t, r)

	score, err := r.IdentifierScore(ctx, "victim")
	if err != nil {
		t.Fatalf("IdentifierScore: %v", err)
	}
	if score < 0.79 || score > 0.81 {
		t.Fatalf("score = %v, want 8 failures out of 10 to read as 0.8", score)
	}
}

func TestReputationBelowMinSamplesScoresZero(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{MinSamples: 5, CacheTTL: time.Nanosecond})
	t.Cleanup(r.Close)

	for range 4 {
		_ = r.RecordAttempt(ctx, attempt("typo", guard.AttemptFailed))
	}
	drain(t, r)

	score, err := r.IdentifierScore(ctx, "typo")
	if err != nil {
		t.Fatalf("IdentifierScore: %v", err)
	}
	if score != 0 {
		t.Fatalf("score = %v, want 0 so a handful of typos cannot convict an account", score)
	}
}

func TestReputationUnknownIdentifierScoresZero(t *testing.T) {
	s := testStore(t)
	r := NewReputation(s, ReputationOptions{MinSamples: 5})
	t.Cleanup(r.Close)

	score, err := r.IdentifierScore(context.Background(), "never-seen")
	if err != nil {
		t.Fatalf("IdentifierScore: %v", err)
	}
	if score != 0 {
		t.Fatalf("score = %v, want 0", score)
	}
}

func TestReputationWindowResets(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{Window: time.Second, MinSamples: 2, CacheTTL: time.Nanosecond})
	t.Cleanup(r.Close)

	for range 4 {
		_ = r.RecordAttempt(ctx, attempt("decays", guard.AttemptFailed))
	}
	drain(t, r)

	if score, _ := r.IdentifierScore(ctx, "decays"); score != 1 {
		t.Fatalf("score = %v, want 1 before the window rolls", score)
	}

	time.Sleep(1200 * time.Millisecond)
	score, err := r.IdentifierScore(ctx, "decays")
	if err != nil {
		t.Fatalf("IdentifierScore: %v", err)
	}
	if score != 0 {
		t.Fatalf("score = %v, want the window to expire old failures", score)
	}
}

func TestReputationCacheServesRepeatReads(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{MinSamples: 1, CacheTTL: time.Minute})
	t.Cleanup(r.Close)

	_ = r.RecordAttempt(ctx, attempt("cached", guard.AttemptFailed))
	drain(t, r)

	if score, _ := r.IdentifierScore(ctx, "cached"); score != 1 {
		t.Fatal("expected a failing score to be readable")
	}

	if _, err := s.pool.Exec(ctx, `update identity_reputation set failures = 0 where identifier_key = 'cached'`); err != nil {
		t.Fatalf("update: %v", err)
	}
	if score, _ := r.IdentifierScore(ctx, "cached"); score != 1 {
		t.Fatal("expected the cached score to be served without re-querying")
	}

	r.invalidate("cached")
	if score, _ := r.IdentifierScore(ctx, "cached"); score != 0 {
		t.Fatal("expected a fresh read after invalidation")
	}
}

func TestReputationIgnoresUnknownResults(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{MinSamples: 1, CacheTTL: time.Nanosecond})
	t.Cleanup(r.Close)

	_ = r.RecordAttempt(ctx, attempt("ignored", guard.AttemptUnknown))
	_ = r.RecordAttempt(ctx, guard.Attempt{Result: guard.AttemptFailed})
	drain(t, r)

	var rows int64
	if err := s.pool.QueryRow(ctx, `select count(*) from identity_reputation`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("rows = %d, want unknown results and empty keys to be skipped", rows)
	}
}

func TestReapDeletesOnlyRowsPastRetention(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := NewReputation(s, ReputationOptions{Window: time.Minute, Retention: time.Hour, MinSamples: 1, CacheTTL: time.Nanosecond})
	t.Cleanup(r.Close)

	_ = r.RecordAttempt(ctx, attempt("fresh", guard.AttemptFailed))
	_ = r.RecordAttempt(ctx, attempt("stale", guard.AttemptFailed))
	drain(t, r)

	if _, err := s.pool.Exec(ctx,
		`update identity_reputation set updated_at = now() - interval '2 hours' where identifier_key = 'stale'`); err != nil {
		t.Fatalf("age row: %v", err)
	}

	deleted, err := r.Reap(ctx)
	if err != nil {
		t.Fatalf("Reap: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want only the stale row", deleted)
	}

	var remaining string
	if err := s.pool.QueryRow(ctx, `select identifier_key from identity_reputation`).Scan(&remaining); err != nil {
		t.Fatalf("select: %v", err)
	}
	if remaining != "fresh" {
		t.Fatalf("remaining = %q, want the recent row kept", remaining)
	}
}

func TestRetentionNeverDropsBelowTheWindow(t *testing.T) {
	s := testStore(t)
	r := NewReputation(s, ReputationOptions{Window: time.Hour, Retention: time.Minute})
	t.Cleanup(r.Close)

	if r.retention != time.Hour {
		t.Fatalf("retention = %v, want it raised to the window so scoring rows are never reaped", r.retention)
	}
}

func TestBlocklistIdentifiers(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	b, err := NewBlocklist(ctx, s, BlocklistOptions{Refresh: time.Hour})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	t.Cleanup(b.Close)

	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "abc"}); blocked {
		t.Fatal("empty blocklist blocked a request")
	}

	if err := b.BlockIdentifier(ctx, "abc", "fraud", "ticket-42", nil); err != nil {
		t.Fatalf("BlockIdentifier: %v", err)
	}
	blocked, reason, err := b.Contains(ctx, guard.Signals{IdentifierKey: "abc"})
	if err != nil || !blocked {
		t.Fatalf("Contains = %v, %v", blocked, err)
	}
	if reason != "identifier_blocklisted:fraud" {
		t.Errorf("reason = %q", reason)
	}

	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "xyz"}); blocked {
		t.Fatal("unrelated identifier was blocked")
	}

	if err := b.UnblockIdentifier(ctx, "abc"); err != nil {
		t.Fatalf("UnblockIdentifier: %v", err)
	}
	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "abc"}); blocked {
		t.Fatal("unblocked identifier is still blocked")
	}
}

func TestBlocklistHonoursExpiry(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	past := time.Now().Add(-time.Minute)
	future := time.Now().Add(time.Hour)

	b, err := NewBlocklist(ctx, s, BlocklistOptions{Refresh: time.Hour})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	t.Cleanup(b.Close)

	if err := b.BlockIdentifier(ctx, "expired", "temp", "", &past); err != nil {
		t.Fatalf("BlockIdentifier: %v", err)
	}
	if err := b.BlockIdentifier(ctx, "active", "temp", "", &future); err != nil {
		t.Fatalf("BlockIdentifier: %v", err)
	}

	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "expired"}); blocked {
		t.Error("an expired ban is still blocking")
	}
	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "active"}); !blocked {
		t.Error("an unexpired ban is not blocking")
	}
}

func TestBlocklistKeepsSnapshotWhenReloadFails(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	b, err := NewBlocklist(ctx, s, BlocklistOptions{Refresh: time.Hour})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	t.Cleanup(b.Close)

	if err := b.BlockIdentifier(ctx, "keep", "fraud", "", nil); err != nil {
		t.Fatalf("BlockIdentifier: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.Reload(cancelled); err == nil {
		t.Fatal("expected the reload to fail")
	}
	if blocked, _, _ := b.Contains(ctx, guard.Signals{IdentifierKey: "keep"}); !blocked {
		t.Fatal("a failed reload dropped the previous snapshot, which would unban everyone")
	}
}

func TestOpenRejectsBadDSN(t *testing.T) {
	if _, err := Open(context.Background(), Options{}); err == nil {
		t.Fatal("expected an error for an empty dsn")
	}
	if _, err := Open(context.Background(), Options{DSN: "not-a-dsn://"}); err == nil {
		t.Fatal("expected an error for an unparseable dsn")
	}
}

func TestBlocklistCloseIsIdempotentAndWaitsForTheRefreshLoop(t *testing.T) {
	s := testStore(t)
	b, err := NewBlocklist(context.Background(), s, BlocklistOptions{Refresh: time.Hour})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}

	b.Close()
	select {
	case <-b.done:
	default:
		t.Fatal("Close returned before the refresh loop exited")
	}
	b.Close()
}

func TestBlocklistCancellingTheConstructorContextStopsTheRefreshLoop(t *testing.T) {
	s := testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	b, err := NewBlocklist(ctx, s, BlocklistOptions{Refresh: time.Hour})
	if err != nil {
		t.Fatalf("NewBlocklist: %v", err)
	}
	t.Cleanup(b.Close)

	cancel()
	select {
	case <-b.done:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh loop ignored cancellation of the constructor context")
	}
}
