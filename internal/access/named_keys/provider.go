package namedkeys

import (
	"context"
	"net/http"
	"strings"

	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
)

// Provider validates requests against a named key store.
type Provider struct {
	store *Store
}

// NewProvider constructs a fail-closed named API key provider.
func NewProvider(store *Store) *Provider {
	return &Provider{store: store}
}

func (p *Provider) Identifier() string {
	return sdkaccess.NamedAPIKeyAccessProviderName
}

// Store returns the provider's key store for the narrow admin handler.
func (p *Provider) Store() *Store {
	if p == nil {
		return nil
	}
	return p.store
}

func (p *Provider) Authenticate(_ context.Context, request *http.Request) (*sdkaccess.Result, *sdkaccess.AuthError) {
	if p == nil || p.store == nil {
		return nil, sdkaccess.NewInternalAuthError("Named API key store is unavailable", nil)
	}
	if errReady := p.store.Ready(); errReady != nil {
		return nil, sdkaccess.NewInternalAuthError("Named API key store is unavailable", errReady)
	}
	candidates := credentialCandidates(request)
	if len(candidates) == 0 {
		return nil, sdkaccess.NewNoCredentialsError()
	}
	for _, candidate := range candidates {
		key, valid, errAuthenticate := p.store.Authenticate(candidate.value)
		if errAuthenticate != nil {
			return nil, sdkaccess.NewInternalAuthError("Named API key authentication failed", errAuthenticate)
		}
		if !valid {
			continue
		}
		return &sdkaccess.Result{
			Provider:  p.Identifier(),
			Principal: "named:" + key.ID,
			Metadata: map[string]string{
				"source": candidate.source,
				"key_id": key.ID,
			},
		}, nil
	}
	return nil, sdkaccess.NewInvalidCredentialError()
}

type credentialCandidate struct {
	value  string
	source string
}

func credentialCandidates(request *http.Request) []credentialCandidate {
	if request == nil {
		return nil
	}
	authorization := extractBearerToken(request.Header.Get("Authorization"))
	candidates := []credentialCandidate{
		{value: authorization, source: "authorization"},
		{value: request.Header.Get("X-Goog-Api-Key"), source: "x-goog-api-key"},
		{value: request.Header.Get("X-Api-Key"), source: "x-api-key"},
	}
	if request.URL != nil {
		candidates = append(candidates,
			credentialCandidate{value: request.URL.Query().Get("key"), source: "query-key"},
			credentialCandidate{value: request.URL.Query().Get("auth_token"), source: "query-auth-token"},
		)
	}
	out := make([]credentialCandidate, 0, len(candidates))
	for _, candidate := range candidates {
		candidate.value = strings.TrimSpace(candidate.value)
		if candidate.value != "" {
			out = append(out, candidate)
		}
	}
	return out
}

func extractBearerToken(header string) string {
	header = strings.TrimSpace(header)
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return header
	}
	return strings.TrimSpace(parts[1])
}
