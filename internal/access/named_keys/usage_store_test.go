package namedkeys

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
)

func TestUsageStoreCollectsOnlySanitizedNamedClaudeAggregates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "named-api-keys-usage.json")
	store, errOpen := OpenUsageStore(path)
	if errOpen != nil {
		t.Fatalf("OpenUsageStore() error = %v", errOpen)
	}
	now := time.Date(2026, 8, 4, 12, 30, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	store.HandleUsage(context.Background(), coreusage.Record{
		Provider:        "claude",
		ExecutorType:    "ClaudeExecutor",
		Model:           "claude-sonnet-4-5\nignored-control",
		APIKey:          "named:AAAAAAAAAAAA",
		RequestedAt:     now.Add(-2 * time.Hour),
		Failed:          true,
		Fail:            coreusage.Failure{StatusCode: 500, Body: "secret failure body"},
		Source:          "secret-upstream-account",
		ResponseHeaders: http.Header{"X-Secret": []string{"secret response header"}},
		Detail: coreusage.Detail{
			InputTokens:         60,
			OutputTokens:        20,
			CacheReadTokens:     30,
			CacheCreationTokens: 10,
			TotalTokens:         120,
		},
	})

	data, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("ReadFile() error = %v", errRead)
	}
	for _, forbidden := range []string{"secret failure body", "secret-upstream-account", "secret response header", "X-Secret"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("usage store contains forbidden raw value %q: %s", forbidden, data)
		}
	}

	keys := []Key{{ID: "AAAAAAAAAAAA", Name: "Ada Lovelace", Email: "ada@dentio.com"}}
	snapshot, errSnapshot := store.Snapshot(keys, now)
	if errSnapshot != nil {
		t.Fatalf("Snapshot() error = %v", errSnapshot)
	}
	if len(snapshot) != 1 {
		t.Fatalf("snapshot length = %d, want 1", len(snapshot))
	}
	got := snapshot[0].Periods.Last24Hours
	if got.Requests != 1 || got.Failures != 1 || got.InputTokens != 100 || got.OutputTokens != 20 || got.CacheReadTokens != 30 || got.CacheWriteTokens != 10 {
		t.Fatalf("24-hour counters = %+v", got)
	}
	if len(snapshot[0].Models) != 1 || strings.Contains(snapshot[0].Models[0].Model, "\n") {
		t.Fatalf("model snapshots = %#v, want one sanitized model", snapshot[0].Models)
	}
}

func TestUsageStoreFiltersPrincipalsProvidersAndRetention(t *testing.T) {
	store, errOpen := OpenUsageStore(filepath.Join(t.TempDir(), "usage.json"))
	if errOpen != nil {
		t.Fatalf("OpenUsageStore() error = %v", errOpen)
	}
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	for _, record := range []coreusage.Record{
		{Provider: "codex", APIKey: "named:AAAAAAAAAAAA", RequestedAt: now},
		{Provider: "claude", APIKey: "raw-secret", RequestedAt: now},
		{Provider: "claude", APIKey: "named:not-valid", RequestedAt: now},
		{Provider: "claude", APIKey: "named:AAAAAAAAAAAA", RequestedAt: now.Add(-31 * 24 * time.Hour)},
	} {
		store.HandleUsage(context.Background(), record)
	}
	snapshot, errSnapshot := store.Snapshot([]Key{{ID: "AAAAAAAAAAAA", Name: "Ada", Email: "ada@dentio.com"}}, now)
	if errSnapshot != nil {
		t.Fatalf("Snapshot() error = %v", errSnapshot)
	}
	if got := snapshot[0].Periods.Last30Days.Requests; got != 0 {
		t.Fatalf("last-30-day requests = %d, want 0", got)
	}
}

func TestUsageStorePersistsAcrossOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	store, errOpen := OpenUsageStore(path)
	if errOpen != nil {
		t.Fatalf("OpenUsageStore() error = %v", errOpen)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	store.now = func() time.Time { return now }
	store.HandleUsage(context.Background(), coreusage.Record{
		Provider: "claude", Model: "claude-opus-4-1", APIKey: "named:AAAAAAAAAAAA", RequestedAt: now,
		Detail: coreusage.Detail{InputTokens: 8, OutputTokens: 2, TotalTokens: 10},
	})

	usageStoreRegistry.Delete(path)
	reopened, errReopen := OpenUsageStore(path)
	if errReopen != nil {
		t.Fatalf("OpenUsageStore() after save error = %v", errReopen)
	}
	snapshot, errSnapshot := reopened.Snapshot([]Key{{ID: "AAAAAAAAAAAA", Name: "Ada", Email: "ada@dentio.com"}}, now)
	if errSnapshot != nil {
		t.Fatalf("Snapshot() error = %v", errSnapshot)
	}
	if got := snapshot[0].Periods.Last30Days.Requests; got != 1 {
		t.Fatalf("persisted requests = %d, want 1", got)
	}
}

func TestUsageStorePath(t *testing.T) {
	if got := UsageStorePath("/data/named-api-keys.json"); got != "/data/named-api-keys-usage.json" {
		t.Fatalf("UsageStorePath() = %q", got)
	}
}
