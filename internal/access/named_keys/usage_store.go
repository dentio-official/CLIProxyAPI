package namedkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	coreusage "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

const (
	usageStoreVersion         = 1
	usageRetentionHours       = 30 * 24
	usageMaxEmployees         = 500
	usageMaxModelsPerEmployee = 32
	usageMaxModelLength       = 96
	usageOtherModel           = "Other"
)

// UsageCounters is a sanitized aggregate. Its token fields are non-overlapping:
// input includes cache reads/writes, while output includes reasoning tokens.
type UsageCounters struct {
	Requests         int64 `json:"requests"`
	Failures         int64 `json:"failures"`
	InputTokens      int64 `json:"input_tokens"`
	OutputTokens     int64 `json:"output_tokens"`
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
}

type usageHour struct {
	StartedAt time.Time                `json:"started_at"`
	Total     UsageCounters            `json:"total"`
	Models    map[string]UsageCounters `json:"models,omitempty"`
}

type employeeUsage struct {
	LastUsedAt time.Time            `json:"last_used_at"`
	Hours      map[string]usageHour `json:"hours"`
}

type usageDiskStore struct {
	Version   int                      `json:"version"`
	UpdatedAt time.Time                `json:"updated_at"`
	Employees map[string]employeeUsage `json:"employees"`
}

// UsagePeriods contains rolling dashboard aggregates calculated from retained
// hourly buckets.
type UsagePeriods struct {
	Last24Hours UsageCounters `json:"last_24_hours"`
	Last7Days   UsageCounters `json:"last_7_days"`
	Last30Days  UsageCounters `json:"last_30_days"`
}

type ModelUsageSnapshot struct {
	Model   string       `json:"model"`
	Periods UsagePeriods `json:"periods"`
}

type EmployeeUsageSnapshot struct {
	KeyID      string               `json:"key_id"`
	Name       string               `json:"name"`
	Email      string               `json:"email"`
	RevokedAt  *time.Time           `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time           `json:"last_used_at,omitempty"`
	Periods    UsagePeriods         `json:"periods"`
	Models     []ModelUsageSnapshot `json:"models"`
}

// UsageStore persists only bounded aggregate counters for named employee keys.
type UsageStore struct {
	path      string
	mu        sync.RWMutex
	employees map[string]employeeUsage
	loadErr   error
	now       func() time.Time
}

var usageStoreRegistry sync.Map

// UsageStorePath derives a sibling aggregate file from the protected named-key
// store path without requiring a second configuration surface.
func UsageStorePath(namedKeyStorePath string) string {
	path := strings.TrimSpace(namedKeyStorePath)
	if path == "" {
		return ""
	}
	extension := filepath.Ext(path)
	base := strings.TrimSuffix(path, extension)
	return base + "-usage" + extension
}

// OpenUsageStore loads or creates a bounded aggregate store.
func OpenUsageStore(path string) (*UsageStore, error) {
	normalizedPath := strings.TrimSpace(path)
	if normalizedPath != "" {
		absolutePath, errAbsolute := filepath.Abs(normalizedPath)
		if errAbsolute != nil {
			return unavailableUsageStore(normalizedPath, fmt.Errorf("resolve named key usage store path: %w", errAbsolute))
		}
		normalizedPath = filepath.Clean(absolutePath)
	}
	if existing, ok := usageStoreRegistry.Load(normalizedPath); ok {
		store := existing.(*UsageStore)
		return store, store.Ready()
	}
	store := &UsageStore{
		path:      normalizedPath,
		employees: make(map[string]employeeUsage),
		now:       func() time.Time { return time.Now().UTC() },
	}
	errLoad := store.load()
	store.loadErr = errLoad
	actual, loaded := usageStoreRegistry.LoadOrStore(normalizedPath, store)
	if loaded {
		shared := actual.(*UsageStore)
		return shared, shared.Ready()
	}
	return store, errLoad
}

func unavailableUsageStore(path string, err error) (*UsageStore, error) {
	store := &UsageStore{
		path:      path,
		employees: make(map[string]employeeUsage),
		now:       func() time.Time { return time.Now().UTC() },
		loadErr:   err,
	}
	return store, err
}

func (s *UsageStore) Ready() error {
	if s == nil {
		return errors.New("named key usage store is unavailable")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

func (s *UsageStore) load() error {
	if s.path == "" {
		return errors.New("named key usage store path is empty")
	}
	info, errLstat := os.Lstat(s.path)
	if errors.Is(errLstat, os.ErrNotExist) {
		return nil
	}
	if errLstat != nil {
		return fmt.Errorf("inspect named key usage store: %w", errLstat)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("named key usage store must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("named key usage store permissions must be 0600 or stricter, got %04o", info.Mode().Perm())
	}
	data, errRead := os.ReadFile(s.path)
	if errRead != nil {
		return fmt.Errorf("read named key usage store: %w", errRead)
	}
	var persisted usageDiskStore
	if errJSON := json.Unmarshal(data, &persisted); errJSON != nil {
		return fmt.Errorf("parse named key usage store: %w", errJSON)
	}
	if persisted.Version != usageStoreVersion {
		return fmt.Errorf("unsupported named key usage store version %d", persisted.Version)
	}
	if len(persisted.Employees) > usageMaxEmployees {
		return fmt.Errorf("named key usage store contains %d employees, maximum is %d", len(persisted.Employees), usageMaxEmployees)
	}
	for keyID, employee := range persisted.Employees {
		if !validKeyID(keyID) {
			return fmt.Errorf("named key usage store contains invalid key id %q", keyID)
		}
		if len(employee.Hours) > usageRetentionHours+1 {
			return fmt.Errorf("named key usage store contains too many hourly buckets for key %q", keyID)
		}
		models := make(map[string]struct{})
		for hourKey, hour := range employee.Hours {
			if hour.StartedAt.IsZero() || hourKey != usageHourKey(hour.StartedAt) {
				return fmt.Errorf("named key usage store contains invalid hour %q", hourKey)
			}
			if len(hour.Models) > usageMaxModelsPerEmployee+1 {
				return fmt.Errorf("named key usage store contains too many models for key %q", keyID)
			}
			for model := range hour.Models {
				models[model] = struct{}{}
			}
		}
		if len(models) > usageMaxModelsPerEmployee+1 {
			return fmt.Errorf("named key usage store contains too many distinct models for key %q", keyID)
		}
	}
	s.employees = persisted.Employees
	if s.employees == nil {
		s.employees = make(map[string]employeeUsage)
	}
	s.pruneLocked(s.now())
	return nil
}

// HandleUsage implements usage.Plugin. It deliberately ignores every record
// field except the safe named principal, provider/model, timestamp, outcome and
// canonical token counters.
func (s *UsageStore) HandleUsage(_ context.Context, record coreusage.Record) {
	if s == nil || !strings.EqualFold(strings.TrimSpace(record.Provider), "claude") {
		return
	}
	principal := strings.TrimSpace(record.APIKey)
	keyID, ok := strings.CutPrefix(principal, "named:")
	if !ok || !validKeyID(keyID) {
		return
	}

	now := s.now().UTC()
	requestedAt := record.RequestedAt.UTC()
	if requestedAt.IsZero() || requestedAt.After(now.Add(5*time.Minute)) {
		requestedAt = now
	}
	oldest := now.Truncate(time.Hour).Add(-(usageRetentionHours - 1) * time.Hour)
	if requestedAt.Before(oldest) {
		return
	}

	detail := coreusage.EnsureTokenBreakdownForProvider(record.Detail, record.Provider, record.ExecutorType)
	counters := UsageCounters{
		Requests:         1,
		InputTokens:      detail.TokenBreakdown.Input.TotalTokens,
		OutputTokens:     detail.TokenBreakdown.Output.TotalTokens,
		CacheReadTokens:  detail.TokenBreakdown.Input.CacheReadTokens,
		CacheWriteTokens: detail.TokenBreakdown.Input.CacheWriteTokens,
	}
	if record.Failed {
		counters.Failures = 1
	}
	model := sanitizeUsageModel(record.Model)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return
	}
	if _, exists := s.employees[keyID]; !exists && len(s.employees) >= usageMaxEmployees {
		return
	}
	employee := s.employees[keyID]
	if employee.Hours == nil {
		employee.Hours = make(map[string]usageHour)
	}
	if requestedAt.After(employee.LastUsedAt) {
		employee.LastUsedAt = requestedAt
	}
	model = boundedUsageModel(employee.Hours, model)
	hourStart := requestedAt.Truncate(time.Hour)
	hourKey := usageHourKey(hourStart)
	hour := employee.Hours[hourKey]
	if hour.StartedAt.IsZero() {
		hour.StartedAt = hourStart
		hour.Models = make(map[string]UsageCounters)
	}
	hour.Total.add(counters)
	modelCounters := hour.Models[model]
	modelCounters.add(counters)
	hour.Models[model] = modelCounters
	employee.Hours[hourKey] = hour
	s.employees[keyID] = employee
	s.pruneLocked(now)
	if errSave := s.saveLocked(now); errSave != nil {
		log.WithError(errSave).Error("persist named employee usage aggregates")
	}
}

func (s *UsageStore) Snapshot(keys []Key, now time.Time) ([]EmployeeUsageSnapshot, error) {
	if errReady := s.Ready(); errReady != nil {
		return nil, errReady
	}
	now = now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]EmployeeUsageSnapshot, 0, len(keys))
	for _, key := range keys {
		snapshot := EmployeeUsageSnapshot{
			KeyID:     key.ID,
			Name:      key.Name,
			Email:     key.Email,
			RevokedAt: cloneTimePointer(key.RevokedAt),
			Models:    []ModelUsageSnapshot{},
		}
		employee, exists := s.employees[key.ID]
		if !exists {
			result = append(result, snapshot)
			continue
		}
		if !employee.LastUsedAt.IsZero() {
			lastUsed := employee.LastUsedAt
			snapshot.LastUsedAt = &lastUsed
		}
		modelPeriods := make(map[string]UsagePeriods)
		for _, hour := range employee.Hours {
			addCountersToPeriods(&snapshot.Periods, hour.StartedAt, now, hour.Total)
			for model, counters := range hour.Models {
				periods := modelPeriods[model]
				addCountersToPeriods(&periods, hour.StartedAt, now, counters)
				modelPeriods[model] = periods
			}
		}
		for model, periods := range modelPeriods {
			snapshot.Models = append(snapshot.Models, ModelUsageSnapshot{Model: model, Periods: periods})
		}
		sort.Slice(snapshot.Models, func(i, j int) bool {
			iTotal := snapshot.Models[i].Periods.Last30Days.InputTokens + snapshot.Models[i].Periods.Last30Days.OutputTokens
			jTotal := snapshot.Models[j].Periods.Last30Days.InputTokens + snapshot.Models[j].Periods.Last30Days.OutputTokens
			if iTotal == jTotal {
				return snapshot.Models[i].Model < snapshot.Models[j].Model
			}
			return iTotal > jTotal
		})
		result = append(result, snapshot)
	}
	return result, nil
}

func addCountersToPeriods(periods *UsagePeriods, hourStart, now time.Time, counters UsageCounters) {
	currentHour := now.Truncate(time.Hour)
	ageHours := int(currentHour.Sub(hourStart).Hours())
	if ageHours < 0 {
		return
	}
	if ageHours < 24 {
		periods.Last24Hours.add(counters)
	}
	if ageHours < 7*24 {
		periods.Last7Days.add(counters)
	}
	if ageHours < usageRetentionHours {
		periods.Last30Days.add(counters)
	}
}

func (c *UsageCounters) add(other UsageCounters) {
	c.Requests += other.Requests
	c.Failures += other.Failures
	c.InputTokens += other.InputTokens
	c.OutputTokens += other.OutputTokens
	c.CacheReadTokens += other.CacheReadTokens
	c.CacheWriteTokens += other.CacheWriteTokens
}

func usageHourKey(start time.Time) string {
	return start.UTC().Truncate(time.Hour).Format("2006-01-02T15")
}

func sanitizeUsageModel(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unknown"
	}
	var builder strings.Builder
	for _, r := range value {
		if unicode.IsControl(r) {
			continue
		}
		if builder.Len()+len(string(r)) > usageMaxModelLength {
			break
		}
		builder.WriteRune(r)
	}
	model := strings.TrimSpace(builder.String())
	if model == "" {
		return "unknown"
	}
	return model
}

func boundedUsageModel(hours map[string]usageHour, model string) string {
	models := make(map[string]struct{})
	for _, hour := range hours {
		if _, exists := hour.Models[model]; exists {
			return model
		}
		for existing := range hour.Models {
			if existing != usageOtherModel {
				models[existing] = struct{}{}
			}
		}
	}
	if len(models) < usageMaxModelsPerEmployee {
		return model
	}
	return usageOtherModel
}

func (s *UsageStore) pruneLocked(now time.Time) {
	oldest := now.UTC().Truncate(time.Hour).Add(-(usageRetentionHours - 1) * time.Hour)
	for keyID, employee := range s.employees {
		for hourKey, hour := range employee.Hours {
			if hour.StartedAt.Before(oldest) {
				delete(employee.Hours, hourKey)
			}
		}
		if len(employee.Hours) == 0 && employee.LastUsedAt.Before(oldest) {
			delete(s.employees, keyID)
			continue
		}
		s.employees[keyID] = employee
	}
}

func (s *UsageStore) saveLocked(now time.Time) error {
	dir := filepath.Dir(s.path)
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		return fmt.Errorf("create named key usage store directory: %w", errMkdir)
	}
	if errChmod := os.Chmod(dir, 0o700); errChmod != nil {
		return fmt.Errorf("protect named key usage store directory: %w", errChmod)
	}
	persisted := usageDiskStore{Version: usageStoreVersion, UpdatedAt: now.UTC(), Employees: s.employees}
	data, errMarshal := json.MarshalIndent(persisted, "", "  ")
	if errMarshal != nil {
		return fmt.Errorf("encode named key usage store: %w", errMarshal)
	}
	data = append(data, '\n')

	tmp, errTemp := os.CreateTemp(dir, ".named-key-usage-*")
	if errTemp != nil {
		return fmt.Errorf("create named key usage store temporary file: %w", errTemp)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if errChmod := tmp.Chmod(0o600); errChmod != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("protect named key usage store temporary file: %w", errChmod)
	}
	if _, errWrite := tmp.Write(data); errWrite != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write named key usage store: %w", errWrite)
	}
	if errSync := tmp.Sync(); errSync != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync named key usage store: %w", errSync)
	}
	if errClose := tmp.Close(); errClose != nil {
		cleanup()
		return fmt.Errorf("close named key usage store: %w", errClose)
	}
	if errRename := os.Rename(tmpName, s.path); errRename != nil {
		cleanup()
		return fmt.Errorf("replace named key usage store: %w", errRename)
	}
	if dirHandle, errOpenDir := os.Open(dir); errOpenDir == nil {
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

func cloneTimePointer(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}
