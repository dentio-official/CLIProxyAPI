package claude

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveTokenToFileCreatesPrivateTokenAndDirectory(t *testing.T) {
	t.Parallel()

	tokenPath := filepath.Join(t.TempDir(), "auth", "claude.json")
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0755); err != nil {
		t.Fatalf("create token directory: %v", err)
	}
	if err := os.WriteFile(tokenPath, []byte("old token"), 0644); err != nil {
		t.Fatalf("create insecure token file: %v", err)
	}

	token := &ClaudeTokenStorage{
		AccessToken:  "access-token",
		RefreshToken: "refresh-token",
		Email:        "developer@dentio.com",
	}
	if err := token.SaveTokenToFile(tokenPath); err != nil {
		t.Fatalf("SaveTokenToFile: %v", err)
	}

	fileInfo, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if got, want := fileInfo.Mode().Perm(), os.FileMode(0600); got != want {
		t.Fatalf("token file mode = %o, want %o", got, want)
	}

	dirInfo, err := os.Stat(filepath.Dir(tokenPath))
	if err != nil {
		t.Fatalf("stat token directory: %v", err)
	}
	if got, want := dirInfo.Mode().Perm(), os.FileMode(0700); got != want {
		t.Fatalf("token directory mode = %o, want %o", got, want)
	}

	contents, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if string(contents) == "old token" {
		t.Fatal("token file was not replaced")
	}
}
