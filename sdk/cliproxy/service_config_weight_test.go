package cliproxy

import (
	"testing"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
)

func TestWeightedRoundRobinRoutingSelector(t *testing.T) {
	state := normalizedRoutingRuntimeState(&internalconfig.Config{
		Routing: internalconfig.RoutingConfig{Strategy: "wrr"},
	})
	if state.strategy != "weighted-round-robin" {
		t.Fatalf("strategy = %q, want weighted-round-robin", state.strategy)
	}
	if _, ok := newRoutingSelector(state).(*coreauth.WeightedRoundRobinSelector); !ok {
		t.Fatalf("selector type = %T, want *auth.WeightedRoundRobinSelector", newRoutingSelector(state))
	}
}

func TestResetDrainRoutingSelector(t *testing.T) {
	for _, input := range []string{"reset-drain", "resetdrain", "edf"} {
		state := normalizedRoutingRuntimeState(&internalconfig.Config{
			SDKConfig: internalconfig.SDKConfig{ProxyURL: " http://proxy.example "},
			Routing:   internalconfig.RoutingConfig{Strategy: input},
		})
		if state.strategy != "reset-drain" {
			t.Fatalf("strategy for %q = %q, want reset-drain", input, state.strategy)
		}
		if state.proxyURL != "http://proxy.example" {
			t.Fatalf("proxy URL for %q = %q, want trimmed proxy URL", input, state.proxyURL)
		}
		if _, ok := newRoutingSelector(state).(*coreauth.ClaudeResetDrainSelector); !ok {
			t.Fatalf("selector type for %q = %T, want *auth.ClaudeResetDrainSelector", input, newRoutingSelector(state))
		}
	}
}

func TestResetDrainRoutingSelectorPreservesSessionAffinity(t *testing.T) {
	selector := newRoutingSelector(routingRuntimeState{
		strategy:        "reset-drain",
		sessionAffinity: true,
	})
	if _, ok := selector.(*coreauth.SessionAffinitySelector); !ok {
		t.Fatalf("selector type = %T, want *auth.SessionAffinitySelector", selector)
	}
}

func TestServiceRejectsInvalidCredentialWeightConfigCommit(t *testing.T) {
	originalCfg := &internalconfig.Config{}
	service := &Service{cfg: originalCfg}
	invalidWeight := internalconfig.MaxCredentialWeight + 1
	newCfg := &internalconfig.Config{
		VertexCompatAPIKey: []internalconfig.VertexCompatKey{{
			APIKey: "vertex-key",
			Weight: &invalidWeight,
		}},
	}

	if service.applyConfigUpdateWithAuthSynthesis(nil, newCfg, true) {
		t.Fatal("hot config application accepted an invalid credential weight")
	}
	if service.cfg != originalCfg {
		t.Fatal("invalid hot config replaced the active config")
	}
	if service.configSequence != 0 {
		t.Fatalf("config sequence = %d, want 0", service.configSequence)
	}
}
