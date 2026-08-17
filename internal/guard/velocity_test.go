package guard

import (
	"context"
	"testing"
	"time"
)

func TestMemoryVelocityStoreSlidingWindow(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	s := NewMemoryVelocityStore()
	s.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		v, err := s.Allow(context.Background(), "k", 3, time.Minute)
		if err != nil || v.Exceeded {
			t.Fatalf("hit %d: exceeded=%v err=%v", i, v.Exceeded, err)
		}
	}
	v, _ := s.Allow(context.Background(), "k", 3, time.Minute)
	if !v.Exceeded {
		t.Fatal("4th hit should exceed limit of 3")
	}
	if v.RetryAfter <= 0 || v.RetryAfter > time.Minute {
		t.Fatalf("retry after = %v", v.RetryAfter)
	}

	now = now.Add(61 * time.Second)
	if v, _ := s.Allow(context.Background(), "k", 3, time.Minute); v.Exceeded {
		t.Fatal("window should have slid clear")
	}
}

func TestMemoryVelocityStoreZeroLimitDisabled(t *testing.T) {
	s := NewMemoryVelocityStore()
	for i := 0; i < 100; i++ {
		if v, _ := s.Allow(context.Background(), "k", 0, time.Minute); v.Exceeded {
			t.Fatal("zero limit must disable the check")
		}
	}
}

func TestMemoryVelocityStoreReap(t *testing.T) {
	now := time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)
	s := NewMemoryVelocityStore()
	s.now = func() time.Time { return now }
	_, _ = s.Allow(context.Background(), "k", 5, time.Minute)

	now = now.Add(10 * time.Minute)
	if got := s.Reap(5 * time.Minute); got != 1 {
		t.Fatalf("reaped %d keys, want 1", got)
	}
}
