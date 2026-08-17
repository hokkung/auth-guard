package guard

import (
	"context"
	"sort"
	"sync"
	"time"
)

const memoryStoreMaxKeys = 200_000

type MemoryVelocityStore struct {
	mu      sync.Mutex
	hits    map[string][]time.Time
	maxKeys int
	now     func() time.Time
}

func NewMemoryVelocityStore() *MemoryVelocityStore {
	return &MemoryVelocityStore{hits: make(map[string][]time.Time), maxKeys: memoryStoreMaxKeys, now: time.Now}
}

func (m *MemoryVelocityStore) Allow(_ context.Context, key string, limit int64, window time.Duration) (Verdict, error) {
	if limit <= 0 {
		return Verdict{}, nil
	}
	now := m.now()
	cutoff := now.Add(-window)

	m.mu.Lock()
	defer m.mu.Unlock()

	times := m.hits[key]
	i := sort.Search(len(times), func(i int) bool { return times[i].After(cutoff) })
	times = times[i:]

	if int64(len(times)) >= limit {
		m.hits[key] = times
		return Verdict{Exceeded: true, RetryAfter: times[0].Add(window).Sub(now)}, nil
	}

	if _, exists := m.hits[key]; !exists && len(m.hits) >= m.maxKeys {
		m.evictLocked(cutoff)
	}
	m.hits[key] = append(times, now)
	return Verdict{}, nil
}

func (m *MemoryVelocityStore) evictLocked(cutoff time.Time) {
	for k, v := range m.hits {
		if len(v) == 0 || !v[len(v)-1].After(cutoff) {
			delete(m.hits, k)
		}
	}
}

func (m *MemoryVelocityStore) Reap(olderThan time.Duration) int {
	cutoff := m.now().Add(-olderThan)
	m.mu.Lock()
	defer m.mu.Unlock()
	before := len(m.hits)
	m.evictLocked(cutoff)
	return before - len(m.hits)
}
