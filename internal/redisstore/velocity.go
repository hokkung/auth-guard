package redisstore

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/fastworkco/auth-guard/internal/guard"
)

var slidingWindow = redis.NewScript(`
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  redis.call('PEXPIRE', key, window)
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = window
  if oldest[2] then
    retry = tonumber(oldest[2]) + window - now
  end
  if retry < 0 then retry = 0 end
  return {1, retry}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {0, 0}
`)

type VelocityStore struct {
	rdb       redis.Scripter
	keyPrefix string
	seq       atomic.Uint64
	now       func() time.Time
}

func NewVelocityStore(rdb redis.Scripter, keyPrefix string) *VelocityStore {
	return &VelocityStore{rdb: rdb, keyPrefix: keyPrefix, now: time.Now}
}

func (s *VelocityStore) Allow(ctx context.Context, key string, limit int64, window time.Duration) (guard.Verdict, error) {
	if limit <= 0 {
		return guard.Verdict{}, nil
	}
	nowMS := s.now().UnixMilli()
	member := fmt.Sprintf("%d-%d", nowMS, s.seq.Add(1))

	res, err := slidingWindow.Run(ctx, s.rdb, []string{s.keyPrefix + key},
		nowMS, window.Milliseconds(), limit, member).Slice()
	if err != nil {
		return guard.Verdict{}, fmt.Errorf("redisstore: sliding window: %w", err)
	}
	if len(res) != 2 {
		return guard.Verdict{}, fmt.Errorf("redisstore: unexpected script result %v", res)
	}
	exceeded, _ := res[0].(int64)
	retryMS, _ := res[1].(int64)
	if exceeded == 0 {
		return guard.Verdict{}, nil
	}
	return guard.Verdict{Exceeded: true, RetryAfter: time.Duration(retryMS) * time.Millisecond}, nil
}
