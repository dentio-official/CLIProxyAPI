package keyadmin

import (
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	namedkeys "github.com/router-for-me/CLIProxyAPI/v7/internal/access/named_keys"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	BasePath                   = "/dentio/employee-keys"
	InternalToolsUsagePath     = "/dentio/internal-tools/usage"
	collectorTokenMaxFileBytes = 4096
	collectorTokenMinLength    = 32
	collectorTokenMaxLength    = 1024
	collectorMaxAPIKeys        = 500
	collectorMaxQuotaWindows   = 16
)

//go:embed assets/index.html assets/app.css assets/app.js
var assets embed.FS

// Handler exposes named client-key lifecycle operations plus sanitized account
// quota and aggregate employee usage snapshots. It never exposes credential
// files, raw OAuth tokens or the general proxy configuration.
type Handler struct {
	store              *namedkeys.Store
	usageStore         *namedkeys.UsageStore
	quotas             quotaSource
	collectorTokenFile string
}

type Option func(*Handler)

// WithClaudeQuotas enables server-side subscription quota polling.
func WithClaudeQuotas(manager *coreauth.Manager, cfg *config.Config) Option {
	return func(handler *Handler) {
		if manager != nil {
			handler.quotas = newClaudeQuotaSource(manager, cfg)
		}
	}
}

// WithEmployeeUsage enables sanitized rolling aggregates for named keys.
func WithEmployeeUsage(store *namedkeys.UsageStore) Option {
	return func(handler *Handler) { handler.usageStore = store }
}

// WithInternalToolsUsageTokenFile enables the exact read-only collector route
// using a dedicated bearer credential loaded from the configured file.
func WithInternalToolsUsageTokenFile(path string) Option {
	return func(handler *Handler) { handler.collectorTokenFile = strings.TrimSpace(path) }
}

func New(store *namedkeys.Store, options ...Option) *Handler {
	handler := &Handler{store: store}
	for _, option := range options {
		if option != nil {
			option(handler)
		}
	}
	return handler
}

func (h *Handler) Register(engine *gin.Engine) {
	if h == nil || h.store == nil || engine == nil {
		return
	}
	group := engine.Group(BasePath)
	group.Use(localDashboardOnly())
	group.GET("", func(c *gin.Context) { c.Redirect(http.StatusTemporaryRedirect, BasePath+"/") })
	group.GET("/", h.index)
	group.GET("/app.css", h.asset("assets/app.css", "text/css; charset=utf-8"))
	group.GET("/app.js", h.asset("assets/app.js", "text/javascript; charset=utf-8"))
	group.GET("/api/keys", h.list)
	group.GET("/api/quotas", h.listQuotas)
	group.GET("/api/usage", h.listUsage)
	group.POST("/api/keys", h.create)
	group.POST("/api/keys/:id/rotate", h.rotate)
	group.DELETE("/api/keys/:id", h.revoke)
	if h.collectorTokenFile != "" {
		engine.GET(InternalToolsUsagePath, h.requireCollectorToken(), h.internalToolsUsage)
	}
}

type internalToolsUsageResponse struct {
	SchemaVersion int                         `json:"schema_version"`
	Provider      string                      `json:"provider"`
	GeneratedAt   string                      `json:"generated_at"`
	Accounts      []internalToolsUsageAccount `json:"accounts"`
	APIKeys       []internalToolsUsageAPIKey  `json:"api_keys"`
}

type internalToolsUsageAccount struct {
	Name    string                          `json:"name"`
	Status  string                          `json:"status"`
	Windows []internalToolsUsageQuotaWindow `json:"windows"`
}

type internalToolsUsageQuotaWindow struct {
	ID               string  `json:"id"`
	Label            string  `json:"label"`
	UsedPercent      float64 `json:"used_percent"`
	RemainingPercent float64 `json:"remaining_percent"`
	ResetsAt         *string `json:"resets_at,omitempty"`
}

type internalToolsUsageAPIKey struct {
	ID         string                     `json:"id"`
	Name       string                     `json:"name"`
	Email      string                     `json:"email"`
	Status     string                     `json:"status"`
	LastUsedAt *time.Time                 `json:"last_used_at,omitempty"`
	Usage      []internalToolsUsagePeriod `json:"usage"`
}

type internalToolsUsagePeriod struct {
	Period                string `json:"period"`
	Requests              int64  `json:"requests"`
	Failures              int64  `json:"failures"`
	InputTokens           int64  `json:"input_tokens"`
	OutputTokens          int64  `json:"output_tokens"`
	CachedInputTokens     int64  `json:"cached_input_tokens"`
	CacheWriteInputTokens int64  `json:"cache_write_input_tokens"`
	TotalTokens           int64  `json:"total_tokens"`
}

func (h *Handler) internalToolsUsage(c *gin.Context) {
	if h.quotas == nil || h.usageStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Usage collector unavailable"})
		return
	}
	keys, errList := h.store.List()
	if errList != nil {
		log.WithError(errList).Error("read named employee metadata for Internal Tools usage collector")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Usage collector unavailable"})
		return
	}
	if len(keys) > collectorMaxAPIKeys {
		keys = keys[:collectorMaxAPIKeys]
	}
	now := time.Now().UTC()
	employees, errSnapshot := h.usageStore.Snapshot(keys, now)
	if errSnapshot != nil {
		log.WithError(errSnapshot).Error("read employee aggregates for Internal Tools usage collector")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Usage collector unavailable"})
		return
	}
	quotaSnapshot := h.quotas.Snapshot(c.Request.Context())
	accounts := make([]internalToolsUsageAccount, 0, len(quotaSnapshot.Accounts))
	for _, account := range quotaSnapshot.Accounts {
		accountWindows := account.Windows
		if len(accountWindows) > collectorMaxQuotaWindows {
			accountWindows = accountWindows[:collectorMaxQuotaWindows]
		}
		windows := make([]internalToolsUsageQuotaWindow, 0, len(accountWindows))
		for _, window := range accountWindows {
			windows = append(windows, internalToolsUsageQuotaWindow{
				ID:               window.ID,
				Label:            window.Label,
				UsedPercent:      window.Utilization,
				RemainingPercent: window.Remaining,
				ResetsAt:         window.ResetsAt,
			})
		}
		accounts = append(accounts, internalToolsUsageAccount{
			Name:    account.Label,
			Status:  account.State,
			Windows: windows,
		})
	}
	apiKeys := make([]internalToolsUsageAPIKey, 0, len(employees))
	for _, employee := range employees {
		status := "active"
		if employee.RevokedAt != nil {
			status = "revoked"
		}
		apiKeys = append(apiKeys, internalToolsUsageAPIKey{
			ID:         employee.KeyID,
			Name:       employee.Name,
			Email:      employee.Email,
			Status:     status,
			LastUsedAt: employee.LastUsedAt,
			Usage: []internalToolsUsagePeriod{
				internalToolsPeriod("24h", employee.Periods.Last24Hours),
				internalToolsPeriod("7d", employee.Periods.Last7Days),
				internalToolsPeriod("30d", employee.Periods.Last30Days),
			},
		})
	}
	c.JSON(http.StatusOK, internalToolsUsageResponse{
		SchemaVersion: 1,
		Provider:      "claude",
		GeneratedAt:   now.Format(time.RFC3339),
		Accounts:      accounts,
		APIKeys:       apiKeys,
	})
}

func internalToolsPeriod(period string, counters namedkeys.UsageCounters) internalToolsUsagePeriod {
	return internalToolsUsagePeriod{
		Period:                period,
		Requests:              counters.Requests,
		Failures:              counters.Failures,
		InputTokens:           counters.InputTokens,
		OutputTokens:          counters.OutputTokens,
		CachedInputTokens:     counters.CacheReadTokens,
		CacheWriteInputTokens: counters.CacheWriteTokens,
		TotalTokens:           counters.InputTokens + counters.OutputTokens,
	}
}

func (h *Handler) requireCollectorToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("X-Content-Type-Options", "nosniff")
		expected, errRead := readCollectorToken(h.collectorTokenFile)
		if errRead != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Usage collector unavailable"})
			return
		}
		provided := bearerToken(c.GetHeader("Authorization"))
		if !constantTimeTokenEqual(expected, provided) || provided == "" {
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}
		c.Next()
	}
}

func readCollectorToken(path string) (string, error) {
	file, errOpen := os.Open(path)
	if errOpen != nil {
		return "", errors.New("collector credential is unavailable")
	}
	defer func() {
		if errClose := file.Close(); errClose != nil {
			log.WithError(errClose).Warn("close Internal Tools collector credential file")
		}
	}()
	data, errRead := io.ReadAll(io.LimitReader(file, collectorTokenMaxFileBytes+1))
	if errRead != nil || len(data) > collectorTokenMaxFileBytes || !utf8.Valid(data) {
		return "", errors.New("collector credential is unavailable")
	}
	token := strings.TrimSpace(string(data))
	if len(token) < collectorTokenMinLength || len(token) > collectorTokenMaxLength || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return "", errors.New("collector credential is unavailable")
	}
	return token, nil
}

func bearerToken(header string) string {
	scheme, token, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" || token != strings.TrimSpace(token) || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return ""
	}
	return token
}

func constantTimeTokenEqual(expected, provided string) bool {
	expectedHash := sha256.Sum256([]byte(expected))
	providedHash := sha256.Sum256([]byte(provided))
	return subtle.ConstantTimeCompare(expectedHash[:], providedHash[:]) == 1
}

func (h *Handler) listQuotas(c *gin.Context) {
	if h.quotas == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Claude quota data is unavailable"})
		return
	}
	c.JSON(http.StatusOK, h.quotas.Snapshot(c.Request.Context()))
}

func (h *Handler) listUsage(c *gin.Context) {
	if h.usageStore == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Employee usage data is unavailable"})
		return
	}
	keys, errList := h.store.List()
	if errList != nil {
		log.WithError(errList).Error("list named employee keys for usage dashboard")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Employee key store is unavailable"})
		return
	}
	snapshot, errSnapshot := h.usageStore.Snapshot(keys, time.Now().UTC())
	if errSnapshot != nil {
		log.WithError(errSnapshot).Error("read named employee usage aggregates")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Employee usage data is unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"employees": snapshot, "generated_at": time.Now().UTC().Format(time.RFC3339)})
}

func localDashboardOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Writer.Header().Del("Access-Control-Allow-Origin")
		c.Writer.Header().Del("Access-Control-Allow-Methods")
		c.Writer.Header().Del("Access-Control-Allow-Headers")
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")

		if !isLoopbackBrowserHost(c.Request.Host) {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		origin := strings.TrimSpace(c.GetHeader("Origin"))
		if origin != "" && !sameOrigin(origin, c.Request.Host) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		if site := strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")); site == "cross-site" {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		if c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead {
			if origin == "" || !strings.HasPrefix(strings.ToLower(c.GetHeader("Content-Type")), "application/json") {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
		}
		c.Next()
	}
}

func isLoopbackBrowserHost(hostport string) bool {
	parsed, errParse := url.Parse("http://" + hostport)
	if errParse != nil {
		return false
	}
	switch strings.ToLower(parsed.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func sameOrigin(origin, requestHost string) bool {
	parsed, errParse := url.Parse(origin)
	if errParse != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return strings.EqualFold(parsed.Host, requestHost) && isLoopbackBrowserHost(parsed.Host)
}

func (h *Handler) index(c *gin.Context) {
	h.serveAsset(c, "assets/index.html", "text/html; charset=utf-8")
}

func (h *Handler) asset(name, contentType string) gin.HandlerFunc {
	return func(c *gin.Context) { h.serveAsset(c, name, contentType) }
}

func (h *Handler) serveAsset(c *gin.Context, name, contentType string) {
	data, errRead := assets.ReadFile(name)
	if errRead != nil {
		log.WithError(errRead).Error("embedded employee key dashboard asset is unavailable")
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	c.Data(http.StatusOK, contentType, data)
}

func (h *Handler) list(c *gin.Context) {
	keys, errList := h.store.List()
	if errList != nil {
		log.WithError(errList).Error("list named employee keys")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Employee key store is unavailable"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"keys": keys})
}

func (h *Handler) create(c *gin.Context) {
	var request struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if errBind := bindJSON(c, &request); errBind != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Enter a valid employee name and email"})
		return
	}
	key, secret, errCreate := h.store.Create(request.Name, request.Email)
	if errCreate != nil {
		status, message := storeErrorResponse(errCreate)
		if status >= http.StatusInternalServerError {
			log.WithError(errCreate).Error("create named employee key")
		}
		c.JSON(status, gin.H{"error": message})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"key": key, "secret": secret})
}

func (h *Handler) rotate(c *gin.Context) {
	key, secret, errRotate := h.store.Rotate(strings.TrimSpace(c.Param("id")))
	if errRotate != nil {
		status, message := storeErrorResponse(errRotate)
		if status >= http.StatusInternalServerError {
			log.WithError(errRotate).Error("rotate named employee key")
		}
		c.JSON(status, gin.H{"error": message})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": key, "secret": secret})
}

func (h *Handler) revoke(c *gin.Context) {
	key, errRevoke := h.store.Revoke(strings.TrimSpace(c.Param("id")))
	if errRevoke != nil {
		status, message := storeErrorResponse(errRevoke)
		if status >= http.StatusInternalServerError {
			log.WithError(errRevoke).Error("revoke named employee key")
		}
		c.JSON(status, gin.H{"error": message})
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": key})
}

func bindJSON(c *gin.Context, target any) error {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8*1024)
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if errDecode := decoder.Decode(target); errDecode != nil {
		return errDecode
	}
	var trailing any
	if errTrailing := decoder.Decode(&trailing); !errors.Is(errTrailing, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func storeErrorResponse(err error) (int, string) {
	switch {
	case errors.Is(err, namedkeys.ErrDuplicateEmail):
		return http.StatusConflict, "An active key already exists for this employee email"
	case errors.Is(err, namedkeys.ErrKeyNotFound):
		return http.StatusNotFound, "Employee key was not found"
	case errors.Is(err, namedkeys.ErrKeyRevoked):
		return http.StatusConflict, "Employee key is already revoked"
	default:
		if strings.Contains(err.Error(), "employee name") || strings.Contains(err.Error(), "employee email") {
			return http.StatusBadRequest, err.Error()
		}
		return http.StatusInternalServerError, "Employee key operation failed"
	}
}
