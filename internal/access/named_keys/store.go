package namedkeys

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	storeVersion   = 1
	keyPrefix      = "dlb"
	keyIDBytes     = 9
	keySecretBytes = 32
)

var (
	ErrDuplicateEmail = errors.New("an active key already exists for this email")
	ErrKeyNotFound    = errors.New("named API key not found")
	ErrKeyRevoked     = errors.New("named API key is already revoked")
	storeRegistry     sync.Map
)

// Key is the non-secret metadata returned by the key store and admin API.
type Key struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Email     string     `json:"email"`
	CreatedAt time.Time  `json:"created_at"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type storedKey struct {
	Key
	Digest string `json:"sha256"`
}

type diskStore struct {
	Version int         `json:"version"`
	Keys    []storedKey `json:"keys"`
}

// Store persists and validates named high-entropy API keys.
type Store struct {
	path    string
	mu      sync.RWMutex
	keys    map[string]storedKey
	loadErr error
	now     func() time.Time
	random  io.Reader
}

// Open loads a named key store. The returned store fails closed during
// authentication if the on-disk state cannot be read or validated.
func Open(path string) (*Store, error) {
	normalizedPath := strings.TrimSpace(path)
	if normalizedPath != "" {
		absolutePath, errAbsolute := filepath.Abs(normalizedPath)
		if errAbsolute != nil {
			return unavailableStore(normalizedPath, fmt.Errorf("resolve named API key store path: %w", errAbsolute))
		}
		normalizedPath = filepath.Clean(absolutePath)
	}
	if existing, ok := storeRegistry.Load(normalizedPath); ok {
		store := existing.(*Store)
		return store, store.Ready()
	}
	store := &Store{
		path:   normalizedPath,
		keys:   make(map[string]storedKey),
		now:    func() time.Time { return time.Now().UTC() },
		random: rand.Reader,
	}
	err := store.load()
	store.loadErr = err
	actual, loaded := storeRegistry.LoadOrStore(normalizedPath, store)
	if loaded {
		shared := actual.(*Store)
		return shared, shared.Ready()
	}
	return store, store.Ready()
}

func unavailableStore(path string, err error) (*Store, error) {
	store := &Store{path: path, keys: make(map[string]storedKey), now: func() time.Time { return time.Now().UTC() }, random: rand.Reader, loadErr: err}
	return store, err
}

// Path returns the configured store path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Ready reports whether the store loaded successfully.
func (s *Store) Ready() error {
	if s == nil {
		return errors.New("named API key store is unavailable")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

func (s *Store) load() error {
	if s.path == "" {
		return errors.New("named API key store path is empty")
	}
	info, errLstat := os.Lstat(s.path)
	if errors.Is(errLstat, os.ErrNotExist) {
		return nil
	}
	if errLstat != nil {
		return fmt.Errorf("inspect named API key store: %w", errLstat)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("named API key store must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("named API key store permissions must be 0600 or stricter, got %04o", info.Mode().Perm())
	}

	data, errRead := os.ReadFile(s.path)
	if errRead != nil {
		return fmt.Errorf("read named API key store: %w", errRead)
	}
	var persisted diskStore
	if errJSON := json.Unmarshal(data, &persisted); errJSON != nil {
		return fmt.Errorf("parse named API key store: %w", errJSON)
	}
	if persisted.Version != storeVersion {
		return fmt.Errorf("unsupported named API key store version %d", persisted.Version)
	}

	loaded := make(map[string]storedKey, len(persisted.Keys))
	for _, entry := range persisted.Keys {
		if errValidate := validateStoredKey(entry); errValidate != nil {
			return fmt.Errorf("invalid named API key %q: %w", entry.ID, errValidate)
		}
		if _, exists := loaded[entry.ID]; exists {
			return fmt.Errorf("duplicate named API key id %q", entry.ID)
		}
		loaded[entry.ID] = entry
	}
	s.keys = loaded
	return nil
}

func validateStoredKey(entry storedKey) error {
	if !validKeyID(entry.ID) {
		return errors.New("invalid id")
	}
	if _, errName := normalizeName(entry.Name); errName != nil {
		return errName
	}
	if _, errEmail := normalizeEmail(entry.Email); errEmail != nil {
		return errEmail
	}
	digest, errDigest := base64.RawURLEncoding.DecodeString(entry.Digest)
	if errDigest != nil || len(digest) != sha256.Size {
		return errors.New("invalid SHA-256 digest")
	}
	if entry.CreatedAt.IsZero() {
		return errors.New("missing creation time")
	}
	return nil
}

// List returns non-secret key metadata, ordered with active keys first and
// newest records first within each status.
func (s *Store) List() ([]Key, error) {
	if errReady := s.Ready(); errReady != nil {
		return nil, errReady
	}
	s.mu.RLock()
	keys := make([]Key, 0, len(s.keys))
	for _, entry := range s.keys {
		keys = append(keys, cloneKey(entry.Key))
	}
	s.mu.RUnlock()
	sort.Slice(keys, func(i, j int) bool {
		iRevoked := keys[i].RevokedAt != nil
		jRevoked := keys[j].RevokedAt != nil
		if iRevoked != jRevoked {
			return !iRevoked
		}
		return keys[i].CreatedAt.After(keys[j].CreatedAt)
	})
	return keys, nil
}

// Create generates a new key. The raw value is returned exactly once and is
// never persisted by the store.
func (s *Store) Create(name, email string) (Key, string, error) {
	normalizedName, errName := normalizeName(name)
	if errName != nil {
		return Key{}, "", errName
	}
	normalizedEmail, errEmail := normalizeEmail(email)
	if errEmail != nil {
		return Key{}, "", errEmail
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return Key{}, "", s.loadErr
	}
	for _, existing := range s.keys {
		if existing.RevokedAt == nil && strings.EqualFold(existing.Email, normalizedEmail) {
			return Key{}, "", ErrDuplicateEmail
		}
	}

	id, raw, digest, errGenerate := s.generateKeyLocked()
	if errGenerate != nil {
		return Key{}, "", errGenerate
	}
	now := s.now()
	entry := storedKey{
		Key: Key{
			ID:        id,
			Name:      normalizedName,
			Email:     normalizedEmail,
			CreatedAt: now,
		},
		Digest: digest,
	}
	s.keys[id] = entry
	if errSave := s.saveLocked(); errSave != nil {
		delete(s.keys, id)
		return Key{}, "", errSave
	}
	return cloneKey(entry.Key), raw, nil
}

// Rotate invalidates the previous value and returns one newly generated raw
// value for the same employee record.
func (s *Store) Rotate(id string) (Key, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return Key{}, "", s.loadErr
	}
	entry, exists := s.keys[id]
	if !exists {
		return Key{}, "", ErrKeyNotFound
	}
	if entry.RevokedAt != nil {
		return Key{}, "", ErrKeyRevoked
	}

	_, raw, digest, errGenerate := s.generateForIDLocked(id)
	if errGenerate != nil {
		return Key{}, "", errGenerate
	}
	now := s.now()
	previous := entry
	entry.Digest = digest
	entry.RotatedAt = &now
	s.keys[id] = entry
	if errSave := s.saveLocked(); errSave != nil {
		s.keys[id] = previous
		return Key{}, "", errSave
	}
	return cloneKey(entry.Key), raw, nil
}

// Revoke permanently disables a named key while retaining its non-secret audit metadata.
func (s *Store) Revoke(id string) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return Key{}, s.loadErr
	}
	entry, exists := s.keys[id]
	if !exists {
		return Key{}, ErrKeyNotFound
	}
	if entry.RevokedAt != nil {
		return cloneKey(entry.Key), nil
	}
	previous := entry
	now := s.now()
	entry.RevokedAt = &now
	s.keys[id] = entry
	if errSave := s.saveLocked(); errSave != nil {
		s.keys[id] = previous
		return Key{}, errSave
	}
	return cloneKey(entry.Key), nil
}

// Authenticate validates a generated key and returns its non-secret identity.
func (s *Store) Authenticate(raw string) (Key, bool, error) {
	if errReady := s.Ready(); errReady != nil {
		return Key{}, false, errReady
	}
	raw = strings.TrimSpace(raw)
	id, ok := parseKeyID(raw)
	if !ok {
		return Key{}, false, nil
	}
	s.mu.RLock()
	entry, exists := s.keys[id]
	s.mu.RUnlock()
	if !exists || entry.RevokedAt != nil {
		return Key{}, false, nil
	}
	want, errDecode := base64.RawURLEncoding.DecodeString(entry.Digest)
	if errDecode != nil || len(want) != sha256.Size {
		return Key{}, false, errors.New("named API key store contains an invalid digest")
	}
	got := sha256.Sum256([]byte(raw))
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return Key{}, false, nil
	}
	return cloneKey(entry.Key), true, nil
}

func (s *Store) generateKeyLocked() (string, string, string, error) {
	for attempts := 0; attempts < 8; attempts++ {
		idBytes := make([]byte, keyIDBytes)
		if _, errRead := io.ReadFull(s.random, idBytes); errRead != nil {
			return "", "", "", fmt.Errorf("generate named API key id: %w", errRead)
		}
		id := base64.RawURLEncoding.EncodeToString(idBytes)
		if _, exists := s.keys[id]; exists {
			continue
		}
		return s.generateForIDLocked(id)
	}
	return "", "", "", errors.New("could not allocate a unique named API key id")
}

func (s *Store) generateForIDLocked(id string) (string, string, string, error) {
	secret := make([]byte, keySecretBytes)
	if _, errRead := io.ReadFull(s.random, secret); errRead != nil {
		return "", "", "", fmt.Errorf("generate named API key secret: %w", errRead)
	}
	raw := keyPrefix + "_" + id + "." + base64.RawURLEncoding.EncodeToString(secret)
	digest := sha256.Sum256([]byte(raw))
	return id, raw, base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if errMkdir := os.MkdirAll(dir, 0o700); errMkdir != nil {
		return fmt.Errorf("create named API key store directory: %w", errMkdir)
	}
	if errChmod := os.Chmod(dir, 0o700); errChmod != nil {
		return fmt.Errorf("protect named API key store directory: %w", errChmod)
	}

	entries := make([]storedKey, 0, len(s.keys))
	for _, entry := range s.keys {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	persisted := diskStore{Version: storeVersion, Keys: entries}
	data, errMarshal := json.MarshalIndent(persisted, "", "  ")
	if errMarshal != nil {
		return fmt.Errorf("encode named API key store: %w", errMarshal)
	}
	data = append(data, '\n')

	tmp, errTemp := os.CreateTemp(dir, ".named-api-keys-*")
	if errTemp != nil {
		return fmt.Errorf("create named API key store temporary file: %w", errTemp)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if errChmod := tmp.Chmod(0o600); errChmod != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("protect named API key store temporary file: %w", errChmod)
	}
	if _, errWrite := tmp.Write(data); errWrite != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write named API key store: %w", errWrite)
	}
	if errSync := tmp.Sync(); errSync != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync named API key store: %w", errSync)
	}
	if errClose := tmp.Close(); errClose != nil {
		cleanup()
		return fmt.Errorf("close named API key store: %w", errClose)
	}
	if errRename := os.Rename(tmpName, s.path); errRename != nil {
		cleanup()
		return fmt.Errorf("replace named API key store: %w", errRename)
	}
	dirHandle, errOpenDir := os.Open(dir)
	if errOpenDir == nil {
		// The rename already committed the new state. A directory fsync is best
		// effort here so a platform-specific fsync failure cannot make the
		// in-memory view diverge from the successfully replaced file.
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

func normalizeName(value string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" || len(name) > 120 {
		return "", errors.New("employee name must be between 1 and 120 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("employee name contains control characters")
		}
	}
	return name, nil
}

func normalizeEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	if email == "" || len(email) > 254 {
		return "", errors.New("employee email is required")
	}
	parsed, errParse := mail.ParseAddress(email)
	if errParse != nil || !strings.EqualFold(parsed.Address, email) {
		return "", errors.New("employee email is invalid")
	}
	return email, nil
}

func parseKeyID(raw string) (string, bool) {
	remainder, hasPrefix := strings.CutPrefix(raw, keyPrefix+"_")
	if !hasPrefix {
		return "", false
	}
	id, encodedSecret, found := strings.Cut(remainder, ".")
	if !found || strings.Contains(encodedSecret, ".") || !validKeyID(id) {
		return "", false
	}
	secret, errDecode := base64.RawURLEncoding.DecodeString(encodedSecret)
	if errDecode != nil || len(secret) != keySecretBytes {
		return "", false
	}
	return id, true
}

func validKeyID(id string) bool {
	decoded, errDecode := base64.RawURLEncoding.DecodeString(id)
	return errDecode == nil && len(decoded) == keyIDBytes && base64.RawURLEncoding.EncodeToString(decoded) == id
}

func cloneKey(key Key) Key {
	cloned := key
	if key.RotatedAt != nil {
		value := *key.RotatedAt
		cloned.RotatedAt = &value
	}
	if key.RevokedAt != nil {
		value := *key.RevokedAt
		cloned.RevokedAt = &value
	}
	return cloned
}
