package namedkeys

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreCreatePersistsOnlyDigestAndMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "named-api-keys.json")
	store := openFreshStore(t, path)
	fixedNow := time.Date(2026, 8, 4, 12, 30, 0, 0, time.UTC)
	store.now = func() time.Time { return fixedNow }

	key, raw, errCreate := store.Create("Anton Admin", "Anton@Dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}
	if key.Email != "anton@dentio.com" || key.CreatedAt != fixedNow {
		t.Fatalf("Create() key = %#v", key)
	}
	if !strings.HasPrefix(raw, "dlb_"+key.ID+".") {
		t.Fatalf("Create() raw key has unexpected shape")
	}

	data, errRead := os.ReadFile(path)
	if errRead != nil {
		t.Fatalf("ReadFile() error = %v", errRead)
	}
	if bytes.Contains(data, []byte(raw)) {
		t.Fatal("store file contains the raw API key")
	}
	_, secretPart, _ := strings.Cut(raw, ".")
	if bytes.Contains(data, []byte(secretPart)) {
		t.Fatal("store file contains the raw API key secret")
	}
	if !bytes.Contains(data, []byte(`"sha256"`)) {
		t.Fatal("store file does not contain a digest")
	}
	info, errStat := os.Stat(path)
	if errStat != nil {
		t.Fatalf("Stat() error = %v", errStat)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("store mode = %04o, want 0600", got)
	}
	dirInfo, errDirStat := os.Stat(filepath.Dir(path))
	if errDirStat != nil {
		t.Fatalf("Stat(store dir) error = %v", errDirStat)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("store directory mode = %04o, want 0700", got)
	}

	matched, valid, errAuthenticate := store.Authenticate(raw)
	if errAuthenticate != nil || !valid || matched.ID != key.ID {
		t.Fatalf("Authenticate() = (%#v, %v, %v)", matched, valid, errAuthenticate)
	}
	publicJSON, errJSON := json.Marshal(matched)
	if errJSON != nil {
		t.Fatalf("Marshal() error = %v", errJSON)
	}
	if bytes.Contains(publicJSON, []byte("sha256")) || bytes.Contains(publicJSON, []byte(secretPart)) {
		t.Fatalf("public key metadata leaked secret material: %s", publicJSON)
	}
}

func TestStoreRotateAndRevokeInvalidateKeys(t *testing.T) {
	store := openFreshStore(t, filepath.Join(t.TempDir(), "keys.json"))
	key, original, errCreate := store.Create("Ada Lovelace", "ada@dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}

	rotated, replacement, errRotate := store.Rotate(key.ID)
	if errRotate != nil {
		t.Fatalf("Rotate() error = %v", errRotate)
	}
	if replacement == original || rotated.RotatedAt == nil {
		t.Fatal("Rotate() did not replace the secret and timestamp the record")
	}
	if _, valid, _ := store.Authenticate(original); valid {
		t.Fatal("original key remained valid after rotation")
	}
	if _, valid, errAuthenticate := store.Authenticate(replacement); errAuthenticate != nil || !valid {
		t.Fatalf("replacement authentication = (%v, %v)", valid, errAuthenticate)
	}

	revoked, errRevoke := store.Revoke(key.ID)
	if errRevoke != nil || revoked.RevokedAt == nil {
		t.Fatalf("Revoke() = (%#v, %v)", revoked, errRevoke)
	}
	if _, valid, _ := store.Authenticate(replacement); valid {
		t.Fatal("replacement key remained valid after revocation")
	}
	if _, _, errRotate = store.Rotate(key.ID); errRotate != ErrKeyRevoked {
		t.Fatalf("Rotate(revoked) error = %v, want ErrKeyRevoked", errRotate)
	}
}

func TestStoreRejectsDuplicateActiveEmailButAllowsReplacementAfterRevoke(t *testing.T) {
	store := openFreshStore(t, filepath.Join(t.TempDir(), "keys.json"))
	key, _, errCreate := store.Create("First", "person@dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}
	if _, _, errDuplicate := store.Create("Duplicate", "PERSON@dentio.com"); errDuplicate != ErrDuplicateEmail {
		t.Fatalf("duplicate Create() error = %v, want ErrDuplicateEmail", errDuplicate)
	}
	if _, errRevoke := store.Revoke(key.ID); errRevoke != nil {
		t.Fatalf("Revoke() error = %v", errRevoke)
	}
	if _, _, errReplacement := store.Create("Replacement", "person@dentio.com"); errReplacement != nil {
		t.Fatalf("replacement Create() error = %v", errReplacement)
	}
}

func TestOpenFailsClosedForLoosePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	data := []byte("{\"version\":1,\"keys\":[]}\n")
	if errWrite := os.WriteFile(path, data, 0o644); errWrite != nil {
		t.Fatalf("WriteFile() error = %v", errWrite)
	}
	storeRegistry.Delete(path)
	store, errOpen := Open(path)
	if errOpen == nil {
		t.Fatal("Open() error = nil, want permissions error")
	}
	if _, valid, errAuthenticate := store.Authenticate("dlb_invalid_invalid"); errAuthenticate == nil || valid {
		t.Fatalf("Authenticate() = (%v, %v), want fail-closed error", valid, errAuthenticate)
	}
}

func TestOpenReusesStoreForConfigReloadAndDashboard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	first := openFreshStore(t, path)
	second, errOpen := Open(path)
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	if first != second {
		t.Fatal("Open() returned different store instances for the same path")
	}
}

func openFreshStore(t *testing.T, path string) *Store {
	t.Helper()
	absolute, errAbsolute := filepath.Abs(path)
	if errAbsolute != nil {
		t.Fatalf("Abs() error = %v", errAbsolute)
	}
	storeRegistry.Delete(filepath.Clean(absolute))
	store, errOpen := Open(path)
	if errOpen != nil {
		t.Fatalf("Open() error = %v", errOpen)
	}
	return store
}
