package stputil

import (
	"context"
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// A handle from WithContext carries its context to the storage and leaves the
// package-level functions unaffected.
// WithContext 返回的句柄把 context 带到存储层，不影响包级函数。
func TestWithContext(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AutoRenew = false
	logic := NewStpLogic(manager.NewManager(memory.NewStorage(), cfg))
	t.Cleanup(logic.CloseManager)

	token, err := logic.Login("1001")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	bound := logic.WithContext(ctx)
	if _, err := bound.GetLoginIDNotCheck(token); !errors.Is(err, context.Canceled) {
		t.Errorf("bound GetLoginIDNotCheck() error = %v, want context.Canceled in the chain", err)
	}
	if !logic.IsLogin(token) {
		t.Error("IsLogin() on the original handle = false, want true")
	}
}
