package keyadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	namedkeys "github.com/router-for-me/CLIProxyAPI/v7/internal/access/named_keys"
	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
)

func TestDashboardIsLoopbackHostOnly(t *testing.T) {
	engine, _ := testEngine(t)

	publicRequest := httptest.NewRequest(http.MethodGet, "http://claude-lb.tools.dentio.ai"+BasePath+"/", nil)
	publicResponse := httptest.NewRecorder()
	engine.ServeHTTP(publicResponse, publicRequest)
	if publicResponse.Code != http.StatusNotFound {
		t.Fatalf("public dashboard status = %d, want 404", publicResponse.Code)
	}

	localRequest := httptest.NewRequest(http.MethodGet, "http://localhost:8318"+BasePath+"/", nil)
	localResponse := httptest.NewRecorder()
	engine.ServeHTTP(localResponse, localRequest)
	if localResponse.Code != http.StatusOK {
		t.Fatalf("local dashboard status = %d, want 200", localResponse.Code)
	}
	if !strings.Contains(localResponse.Body.String(), "Claude-LB dashboard") {
		t.Fatal("dashboard HTML is missing its title")
	}
	if strings.Contains(localResponse.Body.String(), "https://") || strings.Contains(localResponse.Body.String(), "http://") {
		t.Fatal("dashboard HTML references a remote asset")
	}
	if got := localResponse.Header().Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
		t.Fatalf("Content-Security-Policy = %q", got)
	}
}

func TestDashboardCreateListRotateAndRevoke(t *testing.T) {
	engine, store := testEngine(t)

	createPayload := []byte(`{"name":"Katherine Johnson","email":"katherine@dentio.com"}`)
	createResponse := performJSON(engine, http.MethodPost, BasePath+"/api/keys", createPayload, "http://localhost:8318")
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}
	var created struct {
		Key    namedkeys.Key `json:"key"`
		Secret string        `json:"secret"`
	}
	if errJSON := json.Unmarshal(createResponse.Body.Bytes(), &created); errJSON != nil {
		t.Fatalf("create response JSON error = %v", errJSON)
	}
	if created.Secret == "" {
		t.Fatal("create response did not reveal the new secret")
	}

	listRequest := httptest.NewRequest(http.MethodGet, "http://localhost:8318"+BasePath+"/api/keys", nil)
	listResponse := httptest.NewRecorder()
	engine.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("list status = %d", listResponse.Code)
	}
	if bytes.Contains(listResponse.Body.Bytes(), []byte(created.Secret)) || bytes.Contains(listResponse.Body.Bytes(), []byte("sha256")) {
		t.Fatalf("list response leaked secret material: %s", listResponse.Body.String())
	}

	rotatePath := BasePath + "/api/keys/" + created.Key.ID + "/rotate"
	rotateResponse := performJSON(engine, http.MethodPost, rotatePath, []byte(`{}`), "http://localhost:8318")
	if rotateResponse.Code != http.StatusOK {
		t.Fatalf("rotate status = %d, body = %s", rotateResponse.Code, rotateResponse.Body.String())
	}
	var rotated struct {
		Secret string `json:"secret"`
	}
	if errJSON := json.Unmarshal(rotateResponse.Body.Bytes(), &rotated); errJSON != nil {
		t.Fatalf("rotate response JSON error = %v", errJSON)
	}
	if rotated.Secret == "" || rotated.Secret == created.Secret {
		t.Fatal("rotate response did not reveal a replacement secret")
	}
	if _, valid, _ := store.Authenticate(created.Secret); valid {
		t.Fatal("original secret remained valid after dashboard rotation")
	}

	revokePath := BasePath + "/api/keys/" + created.Key.ID
	revokeResponse := performJSON(engine, http.MethodDelete, revokePath, []byte(`{}`), "http://localhost:8318")
	if revokeResponse.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", revokeResponse.Code, revokeResponse.Body.String())
	}
	if _, valid, _ := store.Authenticate(rotated.Secret); valid {
		t.Fatal("replacement secret remained valid after dashboard revocation")
	}
}

func TestDashboardRejectsCrossOriginMutation(t *testing.T) {
	engine, _ := testEngine(t)
	response := performJSON(engine, http.MethodPost, BasePath+"/api/keys", []byte(`{"name":"Mallory","email":"mallory@dentio.com"}`), "https://attacker.example")
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-origin create status = %d, want 403", response.Code)
	}
}

type staticQuotaSource struct{ snapshot quotaSnapshot }

func (s staticQuotaSource) Snapshot(context.Context) quotaSnapshot { return s.snapshot }

func TestDashboardReturnsQuotaAndEmployeeUsageSnapshots(t *testing.T) {
	gin.SetMode(gin.TestMode)
	directory := t.TempDir()
	store, errOpen := namedkeys.Open(filepath.Join(directory, "keys.json"))
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	key, secret, errCreate := store.Create("Grace Hopper", "grace@dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}
	usageStore, errUsageStore := namedkeys.OpenUsageStore(filepath.Join(directory, "usage.json"))
	if errUsageStore != nil {
		t.Fatalf("OpenUsageStore() error = %v", errUsageStore)
	}
	usageStore.HandleUsage(context.Background(), coreusage.Record{
		Provider: "claude", Model: "claude-sonnet-4-5", APIKey: "named:" + key.ID, RequestedAt: time.Now().UTC(),
		Detail: coreusage.Detail{InputTokens: 8, OutputTokens: 2, TotalTokens: 10},
	})

	resetAt := "2026-08-05T10:00:00Z"
	quotas := staticQuotaSource{snapshot: quotaSnapshot{
		FetchedAt: "2026-08-04T10:00:00Z",
		Accounts: []quotaAccount{{
			ID: "safe-index", Label: "claude@dentio.com", State: "active",
			Windows: []quotaWindow{{ID: "five_hour", Label: "5-hour limit", Utilization: 25, Remaining: 75, ResetsAt: &resetAt}},
		}},
	}}
	engine := gin.New()
	New(store, WithEmployeeUsage(usageStore), func(handler *Handler) { handler.quotas = quotas }).Register(engine)

	quotaRequest := httptest.NewRequest(http.MethodGet, "http://localhost:8318"+BasePath+"/api/quotas", nil)
	quotaResponse := httptest.NewRecorder()
	engine.ServeHTTP(quotaResponse, quotaRequest)
	if quotaResponse.Code != http.StatusOK || !strings.Contains(quotaResponse.Body.String(), `"remaining":75`) {
		t.Fatalf("quota response = %d %s", quotaResponse.Code, quotaResponse.Body.String())
	}

	usageRequest := httptest.NewRequest(http.MethodGet, "http://localhost:8318"+BasePath+"/api/usage", nil)
	usageResponse := httptest.NewRecorder()
	engine.ServeHTTP(usageResponse, usageRequest)
	if usageResponse.Code != http.StatusOK || !strings.Contains(usageResponse.Body.String(), `"requests":1`) {
		t.Fatalf("usage response = %d %s", usageResponse.Code, usageResponse.Body.String())
	}
	for _, responseBody := range []string{quotaResponse.Body.String(), usageResponse.Body.String()} {
		if strings.Contains(responseBody, secret) {
			t.Fatal("dashboard aggregate response leaked a named employee key")
		}
	}
}

func testEngine(t *testing.T) (*gin.Engine, *namedkeys.Store) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	store, errOpen := namedkeys.Open(filepath.Join(t.TempDir(), "keys.json"))
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	engine := gin.New()
	New(store).Register(engine)
	return engine, store
}

func performJSON(engine http.Handler, method, path string, body []byte, origin string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "http://localhost:8318"+path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	return response
}
