package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v7/internal/auth/claude"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	"golang.org/x/sync/singleflight"
)

const (
	claudeResetDrainCacheTTL       = 60 * time.Second
	claudeResetDrainRequestTimeout = 8 * time.Second
	claudeResetDrainFetchWorkers   = 8
)

type claudeResetDrainFetch func(context.Context, *Auth) (*claudeauth.OAuthUsage, error)

type claudeResetDrainCacheEntry struct {
	usage       *claudeauth.OAuthUsage
	fetchedAt   time.Time
	tokenDigest [sha256.Size]byte
}

type claudeResetDrainCandidate struct {
	auth            *Auth
	resetAt         time.Time
	recoveryAt      time.Time
	weeklyRemaining float64
	shortRemaining  float64
	resetKnown      bool
	exhausted       bool
	recoveryUnknown bool
}

type claudeResetDrainResult struct {
	auth  *Auth
	entry claudeResetDrainCacheEntry
}

// ClaudeResetDrainSelector drains Claude OAuth accounts in exact weekly reset
// order. It keeps provider usage responses in memory for a bounded interval so
// routing never polls Anthropic once per model request.
type ClaudeResetDrainSelector struct {
	proxyURL       string
	cacheTTL       time.Duration
	requestTimeout time.Duration
	now            func() time.Time
	fetch          claudeResetDrainFetch
	fallback       *RoundRobinSelector

	mu    sync.Mutex
	cache map[string]claudeResetDrainCacheEntry
	group singleflight.Group
}

// NewClaudeResetDrainSelector constructs an exact-reset Claude quota selector.
func NewClaudeResetDrainSelector(proxyURL string) *ClaudeResetDrainSelector {
	selector := &ClaudeResetDrainSelector{
		proxyURL:       strings.TrimSpace(proxyURL),
		cacheTTL:       claudeResetDrainCacheTTL,
		requestTimeout: claudeResetDrainRequestTimeout,
		now:            func() time.Time { return time.Now().UTC() },
		cache:          make(map[string]claudeResetDrainCacheEntry),
		fallback:       &RoundRobinSelector{},
	}
	selector.fetch = selector.fetchClaudeUsage
	return selector
}

// Pick selects the usable Claude OAuth account whose applicable weekly quota
// resets first. Existing cooldown, disabled-account, priority, and per-model
// gates are applied before quota ordering.
func (s *ClaudeResetDrainSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	now := s.currentTime()
	available, errAvailable := getAvailableAuths(auths, provider, model, now)
	if errAvailable != nil {
		return nil, errAvailable
	}
	if !strings.EqualFold(strings.TrimSpace(provider), "claude") {
		if s != nil && s.fallback != nil {
			return s.fallback.Pick(ctx, provider, model, opts, available)
		}
		return (&RoundRobinSelector{}).Pick(ctx, provider, model, opts, available)
	}

	results, errSnapshots := s.loadQuotaSnapshots(ctx, available)
	if errSnapshots != nil {
		return nil, errSnapshots
	}
	candidates := make([]claudeResetDrainCandidate, 0, len(results))
	for _, result := range results {
		candidates = append(candidates, claudeResetDrainCandidateFor(result.auth, result.entry, model, now))
	}

	usable := candidates[:0]
	var earliestRecovery time.Time
	for _, candidate := range candidates {
		if !candidate.exhausted {
			usable = append(usable, candidate)
			continue
		}
		if !candidate.recoveryUnknown && !candidate.recoveryAt.IsZero() && (earliestRecovery.IsZero() || candidate.recoveryAt.Before(earliestRecovery)) {
			earliestRecovery = candidate.recoveryAt
		}
	}
	if len(usable) == 0 {
		if !earliestRecovery.IsZero() {
			return nil, newModelCooldownError(model, "claude", max(0, earliestRecovery.Sub(now)))
		}
		return nil, &Error{Code: "auth_unavailable", Message: "all Claude accounts are quota exhausted"}
	}

	sort.SliceStable(usable, func(i, j int) bool {
		left, right := usable[i], usable[j]
		if left.resetKnown != right.resetKnown {
			return left.resetKnown
		}
		if left.resetKnown && !left.resetAt.Equal(right.resetAt) {
			return left.resetAt.Before(right.resetAt)
		}
		if left.weeklyRemaining != right.weeklyRemaining {
			return left.weeklyRemaining > right.weeklyRemaining
		}
		if left.shortRemaining != right.shortRemaining {
			return left.shortRemaining > right.shortRemaining
		}
		return left.auth.ID < right.auth.ID
	})
	return usable[0].auth, nil
}

func (s *ClaudeResetDrainSelector) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *ClaudeResetDrainSelector) loadQuotaSnapshots(ctx context.Context, auths []*Auth) ([]claudeResetDrainResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	jobs := make(chan *Auth, len(auths))
	results := make(chan claudeResetDrainResult, len(auths))
	for _, candidate := range auths {
		jobs <- candidate
	}
	close(jobs)

	workerCount := min(len(auths), claudeResetDrainFetchWorkers)
	for range workerCount {
		go func() {
			for candidate := range jobs {
				results <- claudeResetDrainResult{auth: candidate, entry: s.quotaSnapshot(candidate)}
			}
		}()
	}

	out := make([]claudeResetDrainResult, 0, len(auths))
	for range auths {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			out = append(out, result)
		}
	}
	return out, nil
}

func (s *ClaudeResetDrainSelector) quotaSnapshot(auth *Auth) claudeResetDrainCacheEntry {
	if s == nil || auth == nil {
		return claudeResetDrainCacheEntry{}
	}
	now := s.currentTime()
	cacheTTL := s.cacheTTL
	if cacheTTL <= 0 {
		cacheTTL = claudeResetDrainCacheTTL
	}
	token := claudeauth.ReadMetadataString(&auth.Metadata, "access_token")
	tokenDigest := sha256.Sum256([]byte(token))
	cacheKey := claudeResetDrainAuthKey(auth)

	if cached, ok := s.cachedQuota(cacheKey, tokenDigest, now, cacheTTL); ok {
		return cached
	}

	groupKey := cacheKey + ":" + hex.EncodeToString(tokenDigest[:8])
	value, _, _ := s.group.Do(groupKey, func() (any, error) {
		refreshNow := s.currentTime()
		if cached, ok := s.cachedQuota(cacheKey, tokenDigest, refreshNow, cacheTTL); ok {
			return cached, nil
		}
		requestTimeout := s.requestTimeout
		if requestTimeout <= 0 {
			requestTimeout = claudeResetDrainRequestTimeout
		}
		requestCtx, cancelRequest := context.WithTimeout(context.Background(), requestTimeout)
		defer cancelRequest()
		// A failed lookup is cached as unknown quota data. Known-reset accounts
		// remain preferred, while an outage does not make every account unusable.
		usage, errFetch := s.fetchUsage(requestCtx, auth)
		if errFetch != nil {
			usage = s.lastGoodQuota(cacheKey, tokenDigest)
		}
		entry := claudeResetDrainCacheEntry{
			usage:       usage,
			fetchedAt:   refreshNow,
			tokenDigest: tokenDigest,
		}
		s.mu.Lock()
		if s.cache == nil {
			s.cache = make(map[string]claudeResetDrainCacheEntry)
		}
		s.cache[cacheKey] = entry
		s.mu.Unlock()
		return entry, nil
	})
	entry, ok := value.(claudeResetDrainCacheEntry)
	if !ok {
		return claudeResetDrainCacheEntry{}
	}
	return entry
}

func (s *ClaudeResetDrainSelector) lastGoodQuota(cacheKey string, tokenDigest [sha256.Size]byte) *claudeauth.OAuthUsage {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[cacheKey]
	if !ok || entry.tokenDigest != tokenDigest {
		return nil
	}
	return entry.usage
}

func (s *ClaudeResetDrainSelector) cachedQuota(cacheKey string, tokenDigest [sha256.Size]byte, now time.Time, ttl time.Duration) (claudeResetDrainCacheEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.cache[cacheKey]
	if !ok || entry.tokenDigest != tokenDigest || entry.fetchedAt.IsZero() || now.Sub(entry.fetchedAt) >= ttl {
		return claudeResetDrainCacheEntry{}, false
	}
	return entry, true
}

func (s *ClaudeResetDrainSelector) fetchUsage(ctx context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
	if s.fetch == nil {
		return nil, errors.New("Claude quota fetcher is unavailable")
	}
	return s.fetch(ctx, auth)
}

func (s *ClaudeResetDrainSelector) fetchClaudeUsage(ctx context.Context, auth *Auth) (*claudeauth.OAuthUsage, error) {
	if auth == nil || auth.AuthKind() != AuthKindOAuth {
		return nil, errors.New("Claude reset-drain requires an OAuth credential")
	}
	token := claudeauth.ReadMetadataString(&auth.Metadata, "access_token")
	if token == "" {
		return nil, errors.New("Claude OAuth access token is unavailable")
	}
	proxyURL := strings.TrimSpace(auth.ProxyURL)
	if proxyURL == "" {
		proxyURL = s.proxyURL
	}
	service := claudeauth.NewClaudeAuthWithProxyURL(nil, proxyURL)
	return service.FetchOAuthUsage(ctx, token)
}

func claudeResetDrainAuthKey(auth *Auth) string {
	if auth == nil {
		return "missing"
	}
	auth.EnsureIndex()
	if auth.Index != "" {
		return auth.Index
	}
	digest := sha256.Sum256([]byte(auth.ID))
	return hex.EncodeToString(digest[:8])
}

func claudeResetDrainCandidateFor(auth *Auth, entry claudeResetDrainCacheEntry, model string, now time.Time) claudeResetDrainCandidate {
	candidate := claudeResetDrainCandidate{
		auth:            auth,
		weeklyRemaining: 100,
		shortRemaining:  100,
	}
	if entry.usage == nil {
		return candidate
	}
	weeklyWindows := claudeApplicableWeeklyWindows(entry.usage, model)
	for _, window := range weeklyWindows {
		remaining, resetAt, utilizationKnown := claudeQuotaWindowState(window, now)
		if !utilizationKnown {
			continue
		}
		candidate.weeklyRemaining = min(candidate.weeklyRemaining, remaining)
		if remaining <= 0 {
			candidate.exhausted = true
			if resetAt.IsZero() {
				candidate.recoveryUnknown = true
			} else {
				candidate.recoveryAt = laterTime(candidate.recoveryAt, resetAt)
			}
		}
		if !resetAt.IsZero() {
			candidate.resetAt = earlierNonZeroTime(candidate.resetAt, resetAt)
			candidate.resetKnown = true
		}
	}

	shortRemaining, shortReset, shortKnown := claudeQuotaWindowState(entry.usage.FiveHour, now)
	if shortKnown {
		candidate.shortRemaining = shortRemaining
		if shortRemaining <= 0 {
			candidate.exhausted = true
			if shortReset.IsZero() {
				candidate.recoveryUnknown = true
			} else {
				candidate.recoveryAt = laterTime(candidate.recoveryAt, shortReset)
			}
		}
	}
	return candidate
}

func claudeApplicableWeeklyWindows(usage *claudeauth.OAuthUsage, model string) []*claudeauth.OAuthUsageWindow {
	if usage == nil {
		return nil
	}
	windows := make([]*claudeauth.OAuthUsageWindow, 0, 4)
	if usage.SevenDay != nil {
		windows = append(windows, usage.SevenDay)
	}
	family := claudeModelFamily(model)
	switch family {
	case "opus":
		if usage.SevenDayOpus != nil {
			windows = append(windows, usage.SevenDayOpus)
		}
	case "sonnet":
		if usage.SevenDaySonnet != nil {
			windows = append(windows, usage.SevenDaySonnet)
		}
	}
	for index := range usage.Limits {
		limit := &usage.Limits[index]
		if !claudeWeeklyLimitApplies(limit, model, family) {
			continue
		}
		windows = append(windows, &claudeauth.OAuthUsageWindow{Utilization: limit.Percent, ResetsAt: limit.ResetsAt})
	}
	return windows
}

func claudeWeeklyLimitApplies(limit *claudeauth.OAuthUsageLimit, model, family string) bool {
	if limit == nil || limit.Percent == nil || (limit.IsActive != nil && !*limit.IsActive) {
		return false
	}
	kind := strings.ToLower(strings.TrimSpace(limit.Kind + " " + limit.Group))
	if !strings.Contains(kind, "week") {
		return false
	}
	scope := strings.TrimSpace(limit.Scope.Model.ID + " " + limit.Scope.Model.DisplayName)
	if scope == "" {
		return true
	}
	if family != "" {
		return claudeModelFamily(scope) == family
	}
	normalizedModel := claudeComparableModel(model)
	normalizedScope := claudeComparableModel(scope)
	return normalizedModel != "" && normalizedScope != "" && (strings.Contains(normalizedModel, normalizedScope) || strings.Contains(normalizedScope, normalizedModel))
}

func claudeModelFamily(model string) string {
	normalized := strings.ToLower(model)
	for _, family := range []string{"opus", "sonnet", "haiku"} {
		if strings.Contains(normalized, family) {
			return family
		}
	}
	return ""
}

func claudeComparableModel(model string) string {
	var builder strings.Builder
	for _, character := range strings.ToLower(model) {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			builder.WriteRune(character)
		}
	}
	return builder.String()
}

func claudeQuotaWindowState(window *claudeauth.OAuthUsageWindow, now time.Time) (remaining float64, resetAt time.Time, utilizationKnown bool) {
	if window == nil || window.Utilization == nil || math.IsNaN(*window.Utilization) || math.IsInf(*window.Utilization, 0) {
		return 100, time.Time{}, false
	}
	utilization := max(0, min(100, *window.Utilization))
	if window.ResetsAt != nil {
		if parsed, errParse := time.Parse(time.RFC3339Nano, strings.TrimSpace(*window.ResetsAt)); errParse == nil && parsed.After(now) {
			resetAt = parsed.UTC()
		}
	}
	return 100 - utilization, resetAt, true
}

func earlierNonZeroTime(left, right time.Time) time.Time {
	if right.IsZero() || (!left.IsZero() && !right.Before(left)) {
		return left
	}
	return right
}

func laterTime(left, right time.Time) time.Time {
	if right.After(left) {
		return right
	}
	return left
}
