package guard

import (
	"context"
	"net/netip"
	"time"
)

type FlowType string

const (
	FlowNone         FlowType = ""
	FlowLogin        FlowType = "login"
	FlowRegistration FlowType = "registration"
	FlowRecovery     FlowType = "recovery"
	FlowVerification FlowType = "verification"
	FlowSettings     FlowType = "settings"
	FlowLogout       FlowType = "logout"
	FlowSession      FlowType = "session"
	FlowPublic       FlowType = "public"
)

type Action int

const (
	ActionAllow Action = iota
	ActionThrottle
	ActionChallenge
	ActionBlock
	ActionDeny
)

func (a Action) String() string {
	switch a {
	case ActionAllow:
		return "ALLOW"
	case ActionThrottle:
		return "THROTTLE"
	case ActionChallenge:
		return "CHALLENGE"
	case ActionBlock:
		return "BLOCK"
	case ActionDeny:
		return "DENY"
	default:
		return "UNKNOWN"
	}
}

type Signals struct {
	FlowType      FlowType
	Method        string
	Path          string
	Identifier    string
	IdentifierKey string
	IP            netip.Addr
	BotScore      int
	BotScored     bool
	DeviceID      string
}

type Decision struct {
	Action     Action
	Score      float64
	Reason     string
	RetryAfter time.Duration
	IssuePass  bool
}

type Outcome struct {
	Signals  Signals
	Decision Decision
	At       time.Time
}

type Verdict struct {
	Exceeded   bool
	RetryAfter time.Duration
}

type VelocityStore interface {
	Allow(ctx context.Context, key string, limit int64, window time.Duration) (Verdict, error)
}

type Blocklist interface {
	Contains(ctx context.Context, s Signals) (blocked bool, reason string, err error)
}

type Reputation interface {
	IdentifierScore(ctx context.Context, identifierKey string) (float64, error)
}

type FlowPolicy struct {
	ChallengeAt      float64
	BlockAt          float64
	IPPerMin         int64
	IdentifierPerMin int64
	ThrottleBackoff  time.Duration
}

var DefaultFlowPolicy = FlowPolicy{
	ChallengeAt:      0.35,
	BlockAt:          0.60,
	IPPerMin:         60,
	IdentifierPerMin: 10,
	ThrottleBackoff:  30 * time.Second,
}

type RiskWeights struct {
	BotScore   float64
	NoDeviceID float64
	Reputation float64
}

var DefaultRiskWeights = RiskWeights{
	BotScore:   0.35,
	NoDeviceID: 0.15,
	Reputation: 0.50,
}

type noopBlocklist struct{}

func (noopBlocklist) Contains(context.Context, Signals) (bool, string, error) { return false, "", nil }

type noopReputation struct{}

func (noopReputation) IdentifierScore(context.Context, string) (float64, error) { return 0, nil }
