package manager

import (
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// A login that cannot end the previous session must fail: otherwise two sessions
// coexist although concurrent login is off.
// 无法结束旧会话的登录必须失败，否则在禁止并发登录时仍会出现两个会话。
func TestSecurity_S25_FailedDisplacementFailsLogin(t *testing.T) {
	st := storagetest.NewFaulty(memory.NewStorage())
	cfg := config.DefaultConfig()
	cfg.IsConcurrent = false
	m := NewManager(st, cfg)
	t.Cleanup(m.CloseManager)

	first := mustLogin(t, m, "web")
	boom := errors.New("boom")
	st.Fail(storagetest.OpSetKeepTTL, boom)
	if _, err := m.Login(t.Context(), "u", "web"); !errors.Is(err, boom) {
		t.Errorf("Login() error = %v, want the storage failure", err)
	}
	st.Heal()
	if !m.IsLogin(t.Context(), first) {
		t.Error("the first session must still be valid")
	}
}
