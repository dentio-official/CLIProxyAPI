package namedkeys

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
)

func TestProviderAuthenticatesAnthropicHeaderWithoutUsingSecretAsPrincipal(t *testing.T) {
	store := openFreshStore(t, filepath.Join(t.TempDir(), "keys.json"))
	key, raw, errCreate := store.Create("Grace Hopper", "grace@dentio.com")
	if errCreate != nil {
		t.Fatalf("Create() error = %v", errCreate)
	}
	request, _ := http.NewRequest(http.MethodPost, "http://proxy.test/v1/messages", nil)
	request.Header.Set("X-Api-Key", raw)

	result, authErr := NewProvider(store).Authenticate(context.Background(), request)
	if authErr != nil {
		t.Fatalf("Authenticate() error = %v", authErr)
	}
	if result.Principal != "named:"+key.ID || result.Principal == raw {
		t.Fatalf("Authenticate() principal = %q", result.Principal)
	}
	if result.Metadata["source"] != "x-api-key" || result.Metadata["key_id"] != key.ID {
		t.Fatalf("Authenticate() metadata = %#v", result.Metadata)
	}
	if _, exists := result.Metadata["email"]; exists {
		t.Fatal("authentication metadata contains employee email")
	}
}

func TestProviderEmptyStoreFailsClosed(t *testing.T) {
	store := openFreshStore(t, filepath.Join(t.TempDir(), "keys.json"))
	provider := NewProvider(store)
	request, _ := http.NewRequest(http.MethodGet, "http://proxy.test/v1/models", nil)
	request.Header.Set("Authorization", "Bearer invalid")
	_, authErr := provider.Authenticate(context.Background(), request)
	if !sdkaccess.IsAuthErrorCode(authErr, sdkaccess.AuthErrorCodeInvalidCredential) {
		t.Fatalf("Authenticate() error = %#v, want invalid credential", authErr)
	}
}
