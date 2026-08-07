package keyadmin

import (
	"context"
	"errors"
	"testing"
	"time"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v7/internal/auth/claude"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
)

func floatPointer(value float64) *float64 { return &value }
func stringPointer(value string) *string  { return &value }

func TestClaudeQuotaSourceSanitizesWindowsAndCaches(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{
		ID:       "claude-account.json",
		Provider: "claude",
		Label:    "account@dentio.com",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{"access_token": "secret-access-token", "email": "account@dentio.com"},
	}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register() error = %v", errRegister)
	}
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	source := newClaudeQuotaSource(manager, nil)
	source.now = func() time.Time { return now }
	calls := 0
	usage := &claudeauth.OAuthUsage{
		FiveHour: &claudeauth.OAuthUsageWindow{Utilization: floatPointer(42.5), ResetsAt: stringPointer("2026-08-04T14:00:00.123Z")},
		SevenDay: &claudeauth.OAuthUsageWindow{Utilization: floatPointer(120), ResetsAt: stringPointer("not-a-date")},
	}
	limit := claudeauth.OAuthUsageLimit{Kind: "weekly_scoped", Group: "weekly", Percent: floatPointer(18), ResetsAt: stringPointer("2026-08-09T09:00:00Z")}
	limit.Scope.Model.DisplayName = "Fable"
	usage.Limits = []claudeauth.OAuthUsageLimit{limit}
	source.fetch = func(_ context.Context, _ *coreauth.Auth, token string) (*claudeauth.OAuthUsage, error) {
		calls++
		if token != "secret-access-token" {
			t.Fatalf("token = %q, want current OAuth token", token)
		}
		return usage, nil
	}

	first := source.Snapshot(context.Background())
	second := source.Snapshot(context.Background())
	if calls != 1 {
		t.Fatalf("fetch calls = %d, want one cached call", calls)
	}
	now = now.Add(quotaCacheTTL - time.Second)
	_ = source.Snapshot(context.Background())
	if calls != 1 {
		t.Fatalf("fetch calls before cache expiry = %d, want one", calls)
	}
	now = now.Add(time.Second)
	_ = source.Snapshot(context.Background())
	if calls != 2 {
		t.Fatalf("fetch calls at cache expiry = %d, want two", calls)
	}
	if len(first.Accounts) != 1 || len(second.Accounts) != 1 {
		t.Fatalf("accounts = %#v / %#v, want one", first.Accounts, second.Accounts)
	}
	windows := first.Accounts[0].Windows
	if len(windows) != 3 {
		t.Fatalf("windows = %#v, want 5-hour, weekly and scoped weekly", windows)
	}
	if windows[0].Remaining != 57.5 || windows[0].ResetsAt == nil || *windows[0].ResetsAt != "2026-08-04T14:00:00Z" {
		t.Fatalf("five-hour window = %#v", windows[0])
	}
	if windows[1].Utilization != 100 || windows[1].Remaining != 0 || windows[1].ResetsAt != nil {
		t.Fatalf("clamped weekly window = %#v", windows[1])
	}
	if windows[2].Label != "Fable weekly" || windows[2].Remaining != 82 {
		t.Fatalf("scoped weekly window = %#v", windows[2])
	}
}

func TestClaudeQuotaSourceReturnsSanitizedError(t *testing.T) {
	manager := coreauth.NewManager(nil, nil, nil)
	auth := &coreauth.Auth{ID: "claude.json", Provider: "claude", Label: "Team", Status: coreauth.StatusActive, Metadata: map[string]any{"access_token": "secret"}}
	if _, errRegister := manager.Register(context.Background(), auth); errRegister != nil {
		t.Fatalf("Register() error = %v", errRegister)
	}
	source := newClaudeQuotaSource(manager, nil)
	source.fetch = func(context.Context, *coreauth.Auth, string) (*claudeauth.OAuthUsage, error) {
		return nil, errors.New("fetch failed with status 401 and secret body")
	}
	snapshot := source.Snapshot(context.Background())
	if len(snapshot.Accounts) != 1 || snapshot.Accounts[0].Error != "OAuth session needs attention" {
		t.Fatalf("account error = %#v", snapshot.Accounts)
	}
}
