package keyadmin

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v7/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

const (
	quotaCacheTTL       = 60 * time.Second
	quotaRequestTimeout = 8 * time.Second
	quotaMaxAccounts    = 64
	quotaMaxScoped      = 16
)

type quotaWindow struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	Utilization float64 `json:"utilization"`
	Remaining   float64 `json:"remaining"`
	ResetsAt    *string `json:"resets_at,omitempty"`
}

type quotaAccount struct {
	ID        string        `json:"id"`
	Label     string        `json:"label"`
	State     string        `json:"state"`
	Error     string        `json:"error,omitempty"`
	Windows   []quotaWindow `json:"windows"`
	FetchedAt *string       `json:"fetched_at,omitempty"`
}

type quotaSnapshot struct {
	FetchedAt string         `json:"fetched_at"`
	Accounts  []quotaAccount `json:"accounts"`
}

type quotaSource interface {
	Snapshot(context.Context) quotaSnapshot
}

type claudeQuotaSource struct {
	manager *coreauth.Manager
	cfg     *config.Config
	now     func() time.Time
	fetch   func(context.Context, *coreauth.Auth, string) (*claudeauth.OAuthUsage, error)

	mu       sync.Mutex
	cached   quotaSnapshot
	cachedAt time.Time
	fetching chan struct{}
}

func newClaudeQuotaSource(manager *coreauth.Manager, cfg *config.Config) *claudeQuotaSource {
	source := &claudeQuotaSource{
		manager: manager,
		cfg:     cfg,
		now:     func() time.Time { return time.Now().UTC() },
	}
	source.fetch = source.fetchAccount
	return source
}

func (s *claudeQuotaSource) Snapshot(ctx context.Context) quotaSnapshot {
	if s == nil || s.manager == nil {
		return quotaSnapshot{FetchedAt: time.Now().UTC().Format(time.RFC3339), Accounts: []quotaAccount{}}
	}
	now := s.now().UTC()
	s.mu.Lock()
	if !s.cachedAt.IsZero() && now.Sub(s.cachedAt) < quotaCacheTTL {
		cached := s.cached
		s.mu.Unlock()
		return cached
	}
	if inFlight := s.fetching; inFlight != nil {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return quotaSnapshot{FetchedAt: now.Format(time.RFC3339), Accounts: []quotaAccount{}}
		case <-inFlight:
			s.mu.Lock()
			cached := s.cached
			s.mu.Unlock()
			return cached
		}
	}
	s.fetching = make(chan struct{})
	inFlight := s.fetching
	s.mu.Unlock()

	snapshot := s.fetchSnapshot(ctx, now)
	s.mu.Lock()
	snapshot = preserveLastGoodQuotas(snapshot, s.cached)
	s.cached = snapshot
	s.cachedAt = now
	close(inFlight)
	s.fetching = nil
	s.mu.Unlock()
	return snapshot
}

func preserveLastGoodQuotas(current, previous quotaSnapshot) quotaSnapshot {
	if len(previous.Accounts) == 0 {
		return current
	}
	lastGood := make(map[string]quotaAccount, len(previous.Accounts))
	for _, account := range previous.Accounts {
		if len(account.Windows) > 0 {
			lastGood[account.ID] = account
		}
	}
	for index := range current.Accounts {
		account := &current.Accounts[index]
		if account.Error == "" || len(account.Windows) > 0 {
			continue
		}
		if previousAccount, exists := lastGood[account.ID]; exists {
			account.Windows = previousAccount.Windows
			account.FetchedAt = previousAccount.FetchedAt
		}
	}
	return current
}

func (s *claudeQuotaSource) fetchSnapshot(ctx context.Context, now time.Time) quotaSnapshot {
	auths := make([]*coreauth.Auth, 0)
	for _, auth := range s.manager.List() {
		if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") || auth.AuthKind() != coreauth.AuthKindOAuth {
			continue
		}
		if token := claudeauth.ReadMetadataString(&auth.Metadata, "access_token"); token == "" {
			continue
		}
		auth.EnsureIndex()
		auths = append(auths, auth)
	}
	sort.Slice(auths, func(i, j int) bool {
		left := strings.ToLower(sanitizeQuotaLabel(auths[i].Label))
		right := strings.ToLower(sanitizeQuotaLabel(auths[j].Label))
		if left == right {
			return auths[i].Index < auths[j].Index
		}
		return left < right
	})
	if len(auths) > quotaMaxAccounts {
		auths = auths[:quotaMaxAccounts]
	}

	accounts := make([]quotaAccount, len(auths))
	var group sync.WaitGroup
	for index, auth := range auths {
		index := index
		auth := auth
		group.Add(1)
		go func() {
			defer group.Done()
			accounts[index] = s.fetchAccountSnapshot(ctx, auth, index, now)
		}()
	}
	group.Wait()
	return quotaSnapshot{FetchedAt: now.Format(time.RFC3339), Accounts: accounts}
}

func (s *claudeQuotaSource) fetchAccountSnapshot(ctx context.Context, auth *coreauth.Auth, ordinal int, now time.Time) quotaAccount {
	label := sanitizeQuotaLabel(auth.Label)
	if label == "" {
		label = fmt.Sprintf("Claude account %d", ordinal+1)
	}
	account := quotaAccount{
		ID:      auth.Index,
		Label:   label,
		State:   "active",
		Windows: []quotaWindow{},
	}
	if auth.Disabled || auth.Status == coreauth.StatusDisabled {
		account.State = "disabled"
		return account
	}
	if auth.Unavailable {
		account.State = "limited"
	}
	token := claudeauth.ReadMetadataString(&auth.Metadata, "access_token")
	requestCtx, cancel := context.WithTimeout(ctx, quotaRequestTimeout)
	defer cancel()
	usage, errFetch := s.fetch(requestCtx, auth, token)
	if errFetch != nil {
		account.Error = quotaErrorMessage(errFetch)
		log.WithFields(log.Fields{"auth_index": auth.Index, "category": account.Error}).Warn("fetch Claude OAuth quota snapshot failed")
		return account
	}
	fetchedAt := now.Format(time.RFC3339)
	account.FetchedAt = &fetchedAt
	account.Windows = sanitizeQuotaWindows(usage)
	return account
}

func (s *claudeQuotaSource) fetchAccount(ctx context.Context, auth *coreauth.Auth, token string) (*claudeauth.OAuthUsage, error) {
	service := claudeauth.NewClaudeAuthWithProxyURL(s.cfg, auth.ProxyURL)
	return service.FetchOAuthUsage(ctx, token)
}

func sanitizeQuotaWindows(usage *claudeauth.OAuthUsage) []quotaWindow {
	if usage == nil {
		return []quotaWindow{}
	}
	windows := make([]quotaWindow, 0, 5+min(len(usage.Limits), quotaMaxScoped))
	appendWindow := func(id, label string, raw *claudeauth.OAuthUsageWindow) {
		if window, ok := sanitizeQuotaWindow(id, label, raw); ok {
			windows = append(windows, window)
		}
	}
	appendWindow("five_hour", "5-hour limit", usage.FiveHour)
	appendWindow("seven_day", "Weekly limit", usage.SevenDay)
	appendWindow("seven_day_opus", "Opus weekly", usage.SevenDayOpus)
	appendWindow("seven_day_sonnet", "Sonnet weekly", usage.SevenDaySonnet)
	appendWindow("seven_day_overage_included", "Weekly incl. extra usage", usage.SevenDayOverageIncluded)

	seenLabels := make(map[string]struct{})
	for _, window := range windows {
		seenLabels[strings.ToLower(window.Label)] = struct{}{}
	}
	for index, limit := range usage.Limits {
		if len(windows) >= 5+quotaMaxScoped || limit.Percent == nil || (limit.IsActive != nil && !*limit.IsActive) {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(limit.Kind + " " + limit.Group))
		if !strings.Contains(kind, "week") {
			continue
		}
		model := sanitizeQuotaLabel(limit.Scope.Model.DisplayName)
		if model == "" {
			continue
		}
		label := model + " weekly"
		if _, exists := seenLabels[strings.ToLower(label)]; exists {
			continue
		}
		raw := &claudeauth.OAuthUsageWindow{Utilization: limit.Percent, ResetsAt: limit.ResetsAt}
		if window, ok := sanitizeQuotaWindow(fmt.Sprintf("scoped_%d", index+1), label, raw); ok {
			windows = append(windows, window)
			seenLabels[strings.ToLower(label)] = struct{}{}
		}
	}
	return windows
}

func sanitizeQuotaWindow(id, label string, raw *claudeauth.OAuthUsageWindow) (quotaWindow, bool) {
	if raw == nil || raw.Utilization == nil || math.IsNaN(*raw.Utilization) || math.IsInf(*raw.Utilization, 0) {
		return quotaWindow{}, false
	}
	utilization := max(0, min(100, *raw.Utilization))
	window := quotaWindow{
		ID:          id,
		Label:       label,
		Utilization: utilization,
		Remaining:   100 - utilization,
	}
	if raw.ResetsAt != nil {
		if resetAt, errParse := time.Parse(time.RFC3339Nano, strings.TrimSpace(*raw.ResetsAt)); errParse == nil {
			formatted := resetAt.UTC().Format(time.RFC3339)
			window.ResetsAt = &formatted
		}
	}
	return window, true
}

func sanitizeQuotaLabel(value string) string {
	value = strings.TrimSpace(value)
	var builder strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) {
			continue
		}
		if builder.Len()+len(string(r)) > 120 {
			break
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}

func quotaErrorMessage(err error) string {
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "status 401") || strings.Contains(message, "status 403"):
		return "OAuth session needs attention"
	case strings.Contains(message, "status 429"):
		return "Anthropic temporarily rate-limited this check"
	case strings.Contains(message, "deadline exceeded") || strings.Contains(message, "context canceled"):
		return "Quota check timed out"
	default:
		return "Quota data is temporarily unavailable"
	}
}
