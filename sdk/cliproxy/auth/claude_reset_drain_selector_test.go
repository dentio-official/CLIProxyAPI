package auth

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v7/internal/auth/claude"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
)

func resetDrainFloat(value float64) *float64 { return &value }
func resetDrainBool(value bool) *bool        { return &value }

func resetDrainWindow(utilization float64, resetAt time.Time) *claudeauth.OAuthUsageWindow {
	reset := resetAt.UTC().Format(time.RFC3339Nano)
	return &claudeauth.OAuthUsageWindow{Utilization: resetDrainFloat(utilization), ResetsAt: &reset}
}

func resetDrainAuth(id string) *Auth {
	return &Auth{
		ID:       id,
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{"access_token": "token-" + id},
	}
}

func TestClaudeResetDrainSelectorPrefersExactEarliestWeeklyReset(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		switch auth.ID {
		case "soon-nearly-drained":
			return &claudeauth.OAuthUsage{
				FiveHour: resetDrainWindow(90, now.Add(2*time.Hour)),
				SevenDay: resetDrainWindow(95, now.Add(2*24*time.Hour)),
			}, nil
		case "later-fresh":
			return &claudeauth.OAuthUsage{
				FiveHour: resetDrainWindow(0, now.Add(4*time.Hour)),
				SevenDay: resetDrainWindow(0, now.Add(2*24*time.Hour+time.Hour)),
			}, nil
		default:
			t.Fatalf("unexpected auth %q", auth.ID)
			return nil, nil
		}
	}

	selected, errPick := selector.Pick(
		context.Background(),
		"claude",
		"claude-sonnet-4-5",
		cliproxyexecutor.Options{},
		[]*Auth{resetDrainAuth("later-fresh"), resetDrainAuth("soon-nearly-drained")},
	)
	if errPick != nil {
		t.Fatalf("Pick() error = %v", errPick)
	}
	if selected == nil || selected.ID != "soon-nearly-drained" {
		t.Fatalf("Pick() = %#v, want soon-nearly-drained", selected)
	}
}

func TestClaudeResetDrainSelectorKeepsRoundRobinForOtherProviders(t *testing.T) {
	t.Parallel()

	selector := NewClaudeResetDrainSelector("")
	auths := []*Auth{resetDrainAuth("a"), resetDrainAuth("b")}
	first, errFirst := selector.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{}, auths)
	if errFirst != nil {
		t.Fatalf("first Pick() error = %v", errFirst)
	}
	second, errSecond := selector.Pick(context.Background(), "codex", "gpt-5.4", cliproxyexecutor.Options{}, auths)
	if errSecond != nil {
		t.Fatalf("second Pick() error = %v", errSecond)
	}
	if first == nil || second == nil || first.ID == second.ID {
		t.Fatalf("non-Claude picks = %#v, %#v; want round-robin alternation", first, second)
	}
}

func TestClaudeResetDrainSelectorUsesApplicableScopedWeeklyLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		usage := &claudeauth.OAuthUsage{
			FiveHour: resetDrainWindow(10, now.Add(2*time.Hour)),
			SevenDay: resetDrainWindow(10, now.Add(24*time.Hour)),
		}
		if auth.ID != "sonnet-exhausted" {
			return usage, nil
		}
		reset := now.Add(3 * time.Hour).Format(time.RFC3339Nano)
		limit := claudeauth.OAuthUsageLimit{
			Kind:     "weekly_scoped",
			Group:    "weekly",
			Percent:  resetDrainFloat(100),
			ResetsAt: &reset,
			IsActive: resetDrainBool(true),
		}
		limit.Scope.Model.ID = "claude-sonnet-4-5"
		limit.Scope.Model.DisplayName = "Sonnet"
		usage.Limits = []claudeauth.OAuthUsageLimit{limit}
		return usage, nil
	}

	selected, errPick := selector.Pick(
		context.Background(),
		"claude",
		"claude-sonnet-4-5",
		cliproxyexecutor.Options{},
		[]*Auth{resetDrainAuth("sonnet-exhausted"), resetDrainAuth("next")},
	)
	if errPick != nil {
		t.Fatalf("Pick() error = %v", errPick)
	}
	if selected == nil || selected.ID != "next" {
		t.Fatalf("Pick() = %#v, want next", selected)
	}
}

func TestClaudeResetDrainSelectorSkipsFiveHourExhaustedAccount(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		usage := &claudeauth.OAuthUsage{SevenDay: resetDrainWindow(20, now.Add(2*24*time.Hour))}
		if auth.ID == "short-exhausted" {
			usage.FiveHour = resetDrainWindow(100, now.Add(time.Hour))
			usage.SevenDay = resetDrainWindow(10, now.Add(24*time.Hour))
		} else {
			usage.FiveHour = resetDrainWindow(40, now.Add(2*time.Hour))
		}
		return usage, nil
	}

	selected, errPick := selector.Pick(
		context.Background(),
		"claude",
		"claude-sonnet-4-5",
		cliproxyexecutor.Options{},
		[]*Auth{resetDrainAuth("short-exhausted"), resetDrainAuth("next")},
	)
	if errPick != nil {
		t.Fatalf("Pick() error = %v", errPick)
	}
	if selected == nil || selected.ID != "next" {
		t.Fatalf("Pick() = %#v, want next", selected)
	}
}

func TestClaudeResetDrainSelectorSkipsExhaustedApplicableModelWindow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		usage := &claudeauth.OAuthUsage{
			FiveHour:     resetDrainWindow(10, now.Add(2*time.Hour)),
			SevenDay:     resetDrainWindow(10, now.Add(2*24*time.Hour)),
			SevenDayOpus: resetDrainWindow(20, now.Add(3*24*time.Hour)),
		}
		if auth.ID == "opus-exhausted" {
			usage.SevenDay = resetDrainWindow(5, now.Add(24*time.Hour))
			usage.SevenDayOpus = resetDrainWindow(100, now.Add(12*time.Hour))
		}
		return usage, nil
	}

	selected, errPick := selector.Pick(
		context.Background(),
		"claude",
		"claude-opus-4-1",
		cliproxyexecutor.Options{},
		[]*Auth{resetDrainAuth("opus-exhausted"), resetDrainAuth("next")},
	)
	if errPick != nil {
		t.Fatalf("Pick() error = %v", errPick)
	}
	if selected == nil || selected.ID != "next" {
		t.Fatalf("Pick() = %#v, want next", selected)
	}
}

func TestClaudeResetDrainSelectorCachesUsageSnapshots(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	var calls atomic.Int32
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		calls.Add(1)
		return &claudeauth.OAuthUsage{
			FiveHour: resetDrainWindow(10, now.Add(time.Hour)),
			SevenDay: resetDrainWindow(10, now.Add(24*time.Hour)),
		}, nil
	}
	auths := []*Auth{resetDrainAuth("a"), resetDrainAuth("b")}

	for range 2 {
		if _, errPick := selector.Pick(context.Background(), "claude", "claude-sonnet-4-5", cliproxyexecutor.Options{}, auths); errPick != nil {
			t.Fatalf("Pick() error = %v", errPick)
		}
	}
	if got := calls.Load(); got != int32(len(auths)) {
		t.Fatalf("usage fetch calls = %d, want %d", got, len(auths))
	}
}

func TestClaudeResetDrainSelectorPreservesLastGoodSnapshotAfterRefreshFailure(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	var failRefresh atomic.Bool
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		if failRefresh.Load() {
			return nil, errors.New("temporary usage endpoint failure")
		}
		reset := now.Add(2 * 24 * time.Hour)
		if auth.ID == "z-sooner" {
			reset = now.Add(24 * time.Hour)
		}
		return &claudeauth.OAuthUsage{
			FiveHour: resetDrainWindow(10, now.Add(2*time.Hour)),
			SevenDay: resetDrainWindow(10, reset),
		}, nil
	}
	auths := []*Auth{resetDrainAuth("a-later"), resetDrainAuth("z-sooner")}

	first, errFirst := selector.Pick(context.Background(), "claude", "claude-sonnet-4-5", cliproxyexecutor.Options{}, auths)
	if errFirst != nil || first == nil || first.ID != "z-sooner" {
		t.Fatalf("initial Pick() = %#v, %v; want z-sooner", first, errFirst)
	}
	now = now.Add(claudeResetDrainCacheTTL + time.Second)
	failRefresh.Store(true)
	second, errSecond := selector.Pick(context.Background(), "claude", "claude-sonnet-4-5", cliproxyexecutor.Options{}, auths)
	if errSecond != nil || second == nil || second.ID != "z-sooner" {
		t.Fatalf("Pick() after refresh failure = %#v, %v; want preserved z-sooner ordering", second, errSecond)
	}
}

func TestClaudeResetDrainSelectorReportsEarliestCompleteRecoveryWhenAllAccountsExhausted(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 5, 12, 0, 0, 0, time.UTC)
	selector := NewClaudeResetDrainSelector("")
	selector.now = func() time.Time { return now }
	selector.fetch = func(_ context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
		shortReset := now.Add(2 * time.Hour)
		weeklyUtilization := 50.0
		weeklyReset := now.Add(24 * time.Hour)
		if auth.ID == "earlier" {
			shortReset = now.Add(time.Hour)
			weeklyUtilization = 100
			weeklyReset = now.Add(3 * time.Hour)
		}
		return &claudeauth.OAuthUsage{
			FiveHour: resetDrainWindow(100, shortReset),
			SevenDay: resetDrainWindow(weeklyUtilization, weeklyReset),
		}, nil
	}

	selected, errPick := selector.Pick(
		context.Background(),
		"claude",
		"claude-sonnet-4-5",
		cliproxyexecutor.Options{},
		[]*Auth{resetDrainAuth("later"), resetDrainAuth("earlier")},
	)
	if selected != nil {
		t.Fatalf("Pick() = %#v, want nil", selected)
	}
	var cooldownErr *modelCooldownError
	if !errors.As(errPick, &cooldownErr) {
		t.Fatalf("Pick() error = %v, want modelCooldownError", errPick)
	}
	if cooldownErr.resetIn != 2*time.Hour {
		t.Fatalf("resetIn = %s, want 2h", cooldownErr.resetIn)
	}
}
