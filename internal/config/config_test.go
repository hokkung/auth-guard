package config

import (
	"strings"
	"testing"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GUARD_KRATOS_PUBLIC_URL", "http://kratos:4433")
	t.Setenv("GUARD_IDENTIFIER_PEPPER", strings.Repeat("p", 32))
}

func TestLoadSentinel(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_REDIS_SENTINEL_ADDRS", "sentinel-a:26379, sentinel-b:26379 ,sentinel-c:26379")
	t.Setenv("GUARD_REDIS_MASTER_NAME", "authguard-master")

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Redis.UsesSentinel() || !c.Redis.Enabled() {
		t.Fatal("sentinel config not detected")
	}
	if len(c.Redis.SentinelAddrs) != 3 || c.Redis.SentinelAddrs[1] != "sentinel-b:26379" {
		t.Fatalf("sentinel addrs = %v", c.Redis.SentinelAddrs)
	}
}

func TestLoadSentinelRequiresMasterName(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_REDIS_SENTINEL_ADDRS", "sentinel-a:26379")

	if _, err := Load(); err == nil {
		t.Fatal("expected an error when the master name is missing")
	}
}

func TestLoadRejectsSentinelAndDirectAddr(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_REDIS_ADDR", "redis:6379")
	t.Setenv("GUARD_REDIS_SENTINEL_ADDRS", "sentinel-a:26379")
	t.Setenv("GUARD_REDIS_MASTER_NAME", "authguard-master")

	if _, err := Load(); err == nil {
		t.Fatal("expected an error when both direct and sentinel addresses are set")
	}
}

func TestLoadRejectsReplicaReads(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_REDIS_SENTINEL_ADDRS", "sentinel-a:26379")
	t.Setenv("GUARD_REDIS_MASTER_NAME", "authguard-master")
	t.Setenv("GUARD_REDIS_REPLICA_READS", "true")

	if _, err := Load(); err == nil {
		t.Fatal("expected an error when replica reads are enabled")
	}
}

func TestLoadWithoutRedisFallsBackToMemory(t *testing.T) {
	setBaseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Redis.Enabled() {
		t.Fatal("redis should be disabled when nothing is configured")
	}
}

func TestLoadRequiresPepper(t *testing.T) {
	t.Setenv("GUARD_KRATOS_PUBLIC_URL", "http://kratos:4433")
	t.Setenv("GUARD_IDENTIFIER_PEPPER", "too-short")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error for a short pepper")
	}
}

func TestLoadPolicyOverridesAndThresholdOrder(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("GUARD_FLOW_LOGIN_IP_PER_MIN", "7")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Policies["login"].IPPerMin; got != 7 {
		t.Fatalf("login IPPerMin = %d, want 7", got)
	}

	t.Setenv("GUARD_FLOW_LOGIN_CHALLENGE_AT", "0.9")
	t.Setenv("GUARD_FLOW_LOGIN_BLOCK_AT", "0.5")
	if _, err := Load(); err == nil {
		t.Fatal("expected an error when the challenge threshold exceeds the block threshold")
	}
}
