package manager

import (
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// faultyManager is a Manager over a storage whose operations can be made to fail.
// faultyManager 返回一个存储操作可注入故障的 Manager。
func faultyManager(t *testing.T) (*Manager, *storagetest.Faulty) {
	t.Helper()
	faulty := storagetest.NewFaulty(memory.NewStorage())
	mgr, err := New(faulty, WithConfig(config.DefaultConfig()))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t.Cleanup(mgr.CloseManager)
	return mgr, faulty
}

// Every check must refuse when the storage cannot answer.
// 存储无法应答时，每个校验入口都必须拒绝。
func TestSecurity_S7_ChecksFailClosed(t *testing.T) {
	mgr, faulty := faultyManager(t)
	ctx := t.Context()
	token, err := mgr.Login(ctx, "1000")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if err := mgr.SetPermissions(ctx, "1000", []string{"read"}); err != nil {
		t.Fatalf("SetPermissions() error = %v", err)
	}

	faulty.FailAll(errors.New("storage down"))

	if mgr.IsLogin(ctx, token) {
		t.Error("IsLogin() = true")
	}
	if mgr.HasPermission(ctx, "1000", "read") {
		t.Error("HasPermission() = true")
	}
	if !mgr.IsDisable(ctx, "1000") {
		t.Error("IsDisable() = false, an unreadable ban must count as banned")
	}
	if !mgr.IsDisableLevel(ctx, "1000", "pay", 1) {
		t.Error("IsDisableLevel() = false")
	}
	if err := mgr.CheckDisableLevel(ctx, "1000", "pay", 1); !errors.Is(err, errs.ErrStorageUnavailable) {
		t.Errorf("CheckDisableLevel() error = %v, want ErrStorageUnavailable", err)
	}
	// The caller must see the outage, not a ban | 调用方应看到存储故障而不是「已封禁」
	if _, err := mgr.Login(ctx, "1000"); !errors.Is(err, errs.ErrStorageUnavailable) {
		t.Errorf("Login() error = %v, want ErrStorageUnavailable", err)
	}
}

// A one-time credential must not be handed out when it cannot be marked used.
// 一次性凭证无法标记为已使用时不得放行。
func TestSecurity_S8_ConsumeFailureRefuses(t *testing.T) {
	mgr, faulty := faultyManager(t)
	ctx := t.Context()
	temp, err := mgr.CreateTempToken(ctx, "1000", 60, "")
	if err != nil {
		t.Fatalf("CreateTempToken() error = %v", err)
	}

	faulty.Fail(storagetest.OpSet, errors.New("read only"))
	faulty.Fail(storagetest.OpSetKeepTTL, errors.New("read only"))

	if _, err := mgr.VerifyTempToken(ctx, temp.Token); err == nil {
		t.Error("VerifyTempToken() error = nil")
	}
}

// Disable reports sessions it could not sign out, and still bans.
// Disable 要报告未能注销的会话，同时封禁照常生效。
func TestDisableReportsRevokeFailure(t *testing.T) {
	mgr, faulty := faultyManager(t)
	ctx := t.Context()
	if _, err := mgr.Login(ctx, "1000"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	faulty.Fail(storagetest.OpDelete, errors.New("delete refused"))

	if err := mgr.Disable(ctx, "1000", 0); err == nil {
		t.Error("Disable() error = nil")
	}
	if !mgr.IsDisable(ctx, "1000") {
		t.Error("IsDisable() = false")
	}
}

// Signing in again keeps what was stored in the account session (Q16).
// 再次登录要保留账号 Session 里已有的数据（Q16）。
func TestLoginKeepsAccountSession(t *testing.T) {
	mgr, _ := faultyManager(t)
	ctx := t.Context()
	if _, err := mgr.Login(ctx, "1000"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if err := mgr.SetPermissions(ctx, "1000", []string{"read"}); err != nil {
		t.Fatalf("SetPermissions() error = %v", err)
	}
	if _, err := mgr.Login(ctx, "1000", "mobile"); err != nil {
		t.Fatalf("Login(mobile) error = %v", err)
	}
	if !mgr.HasPermission(ctx, "1000", "read") {
		t.Error("HasPermission() = false, the second login erased the session")
	}
}
