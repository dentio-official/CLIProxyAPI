package keyadmin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	namedkeys "github.com/router-for-me/CLIProxyAPI/v7/internal/access/named_keys"
	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
)

func TestInternalToolsUsageCollectorRequiresDedicatedTokenAndSanitizesResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	directory := t.TempDir()
	store, errOpen := namedkeys.Open(filepath.Join(directory, "keys.json"))
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	key, rawKey, errCreate := store.Create("Grace Hopper", "grace@dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}
	usageStore, errUsageStore := namedkeys.OpenUsageStore(filepath.Join(directory, "usage.json"))
	if errUsageStore != nil {
		t.Fatalf("OpenUsageStore() error = %v", errUsageStore)
	}
	usageStore.HandleUsage(context.Background(), coreusage.Record{
		Provider: "claude", Model: "claude-sonnet-4-5", APIKey: "named:" + key.ID, RequestedAt: time.Now().UTC(),
		Detail: coreusage.Detail{InputTokens: 80, OutputTokens: 20, TotalTokens: 100},
	})

	resetAt := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	quotaWindows := []quotaWindow{
		{ID: "five_hour", Label: "5-hour limit", Utilization: 25, Remaining: 75, ResetsAt: &resetAt},
		{ID: "seven_day", Label: "7-day limit", Utilization: 40, Remaining: 60, ResetsAt: &resetAt},
	}
	for len(quotaWindows) < collectorMaxQuotaWindows {
		quotaWindows = append(quotaWindows, quotaWindow{ID: "scoped", Label: "Scoped weekly", Remaining: 100})
	}
	quotaWindows = append(quotaWindows, quotaWindow{ID: "over_bound", Label: "over-bound-must-not-leak"})
	quotas := staticQuotaSource{snapshot: quotaSnapshot{
		FetchedAt: time.Now().UTC().Format(time.RFC3339),
		Accounts: []quotaAccount{{
			ID: "oauth-index-must-not-leak", Label: "Claude pool A", State: "active",
			Windows: quotaWindows,
		}},
	}}
	collectorToken := "claude-collector-token-with-at-least-32-characters"
	tokenFile := filepath.Join(directory, "collector-token")
	if errWrite := os.WriteFile(tokenFile, []byte(collectorToken), 0o600); errWrite != nil {
		t.Fatalf("WriteFile() error = %v", errWrite)
	}
	engine := gin.New()
	New(
		store,
		WithEmployeeUsage(usageStore),
		func(handler *Handler) { handler.quotas = quotas },
		WithInternalToolsUsageTokenFile(tokenFile),
	).Register(engine)

	unauthorizedRequest := httptest.NewRequest(http.MethodGet, "https://claude-lb.example"+InternalToolsUsagePath, nil)
	unauthorizedResponse := httptest.NewRecorder()
	engine.ServeHTTP(unauthorizedResponse, unauthorizedRequest)
	if unauthorizedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want 401", unauthorizedResponse.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "https://claude-lb.example"+InternalToolsUsagePath, nil)
	request.Header.Set("Authorization", "Bearer "+collectorToken)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("collector response = %d %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`"provider":"claude"`,
		`"name":"Claude pool A"`,
		`"used_percent":25`,
		`"remaining_percent":75`,
		`"label":"7-day limit"`,
		`"name":"Grace Hopper"`,
		`"email":"grace@dentio.com"`,
		`"period":"7d"`,
		`"total_tokens":100`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("collector response missing %s: %s", expected, body)
		}
	}
	for _, forbidden := range []string{rawKey, collectorToken, "oauth-index-must-not-leak", "sha256", "access_token"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("collector response leaked forbidden value %q", forbidden)
		}
	}
	if strings.Contains(unauthorizedResponse.Body.String(), collectorToken) {
		t.Fatal("unauthorized response leaked collector token")
	}
	if strings.Count(body, `"used_percent"`) != collectorMaxQuotaWindows || strings.Contains(body, "over-bound-must-not-leak") {
		t.Fatal("collector quota windows were not bounded")
	}

	mutationRequest := httptest.NewRequest(http.MethodPost, "https://claude-lb.example"+InternalToolsUsagePath, nil)
	mutationRequest.Header.Set("Authorization", "Bearer "+collectorToken)
	mutationResponse := httptest.NewRecorder()
	engine.ServeHTTP(mutationResponse, mutationRequest)
	if mutationResponse.Code != http.StatusNotFound {
		t.Fatalf("collector mutation status = %d, want 404", mutationResponse.Code)
	}
}

func TestInternalToolsUsageCollectorIsAbsentWithoutTokenFile(t *testing.T) {
	engine, store := testEngine(t)
	request := httptest.NewRequest(http.MethodGet, "https://claude-lb.example"+InternalToolsUsagePath, nil)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("collector status = %d, want 404", response.Code)
	}
	if store == nil {
		t.Fatal("test store is nil")
	}
}

func TestInternalToolsUsageCollectorTokenFailureIsSanitized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store, errOpen := namedkeys.Open(filepath.Join(t.TempDir(), "keys.json"))
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	missingPath := filepath.Join(t.TempDir(), "missing-token")
	engine := gin.New()
	New(store, WithInternalToolsUsageTokenFile(missingPath)).Register(engine)
	request := httptest.NewRequest(http.MethodGet, "https://claude-lb.example"+InternalToolsUsagePath, nil)
	request.Header.Set("Authorization", "Bearer supplied-token-with-at-least-32-characters")
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("collector status = %d, want 503", response.Code)
	}
	if strings.Contains(response.Body.String(), missingPath) || strings.Contains(response.Body.String(), "supplied-token") {
		t.Fatalf("collector error leaked sensitive detail: %s", response.Body.String())
	}
}
