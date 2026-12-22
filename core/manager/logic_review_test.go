package manager

import (
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

func newReviewManager(t *testing.T, edit func(*config.Config)) (*Manager, *memory.Storage) {
	t.Helper()
	cfg := config.DefaultConfig()
	edit(cfg)
	storage := memory.NewStorage()
	m := NewManager(storage, cfg)
	t.Cleanup(m.CloseManager)
	return m, storage
}

func mustLogin(t *testing.T, m *Manager, device string) string {
	t.Helper()
	token, err := m.Login(t.Context(), "u", device)
	if err != nil {
		t.Fatalf("Login(%q) error = %v", device, err)
	}
	return token
}

// Without concurrent login a second sign-in displaces the first, whatever IsShare says.
// 不允许并发登录时，第二次登录必须顶掉第一次，与 IsShare 无关。
func TestShareNeedsConcurrent(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.IsConcurrent = false })
	first := mustLogin(t, m, "web")
	second := mustLogin(t, m, "web")
	if first == second || m.IsLogin(t.Context(), first) {
		t.Errorf("first = %s, second = %s: the first session was not displaced", first, second)
	}
}

// Neither renewal nor a role grant may shorten a longer account session.
// 续期和授权都不能把更长的账号 Session 缩短。
func TestAccountSessionIsNeverShortened(t *testing.T) {
	m, storage := newReviewManager(t, func(c *config.Config) {
		c.Timeout, c.RememberMeTimeout, c.IsShare = 3600, 86400, false
	})
	if _, err := m.LoginRememberMe(t.Context(), "u", "app"); err != nil {
		t.Fatalf("LoginRememberMe() error = %v", err)
	}
	web := mustLogin(t, m, "web")
	key := m.prefix + "session:u"

	check := func(step string) {
		t.Helper()
		ttl, err := storage.TTL(t.Context(), key)
		if err != nil || ttl < 23*time.Hour {
			t.Errorf("after %s: session TTL = %v, %v", step, ttl, err)
		}
	}
	if err := m.SetRoles(t.Context(), "u", []string{"admin"}); err != nil {
		t.Fatalf("SetRoles() error = %v", err)
	}
	check("SetRoles")
	if err := m.LoginByToken(t.Context(), "u", web); err != nil {
		t.Fatalf("LoginByToken() error = %v", err)
	}
	check("renewal")
}

// Renewing a token renews its Token-Session.
// Token 续期时 Token-Session 一起续期。
func TestRenewKeepsTokenSession(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) {
		c.Timeout, c.RightNowCreateTokenSession = 3600, true
	})
	token := mustLogin(t, m, "web")
	if err := m.RenewTimeout(t.Context(), token, 86400); err != nil {
		t.Fatalf("RenewTimeout() error = %v", err)
	}
	seconds, err := m.GetTokenSessionTimeout(t.Context(), token)
	if err != nil || seconds < 82800 {
		t.Errorf("GetTokenSessionTimeout() = %d, %v; want about a day", seconds, err)
	}
}

// An account key left behind by an expired token is not a logout failure.
// 过期 Token 遗留的账号键不应让登出失败。
func TestStaleAccountKeyIsAlreadyRevoked(t *testing.T) {
	for name, revoke := range map[string]func(*Manager) error{
		"logout":  func(m *Manager) error { return m.Logout(t.Context(), "u", "web") },
		"disable": func(m *Manager) error { return m.Disable(t.Context(), "u", time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			m, storage := newReviewManager(t, func(c *config.Config) { c.IsShare = false })
			first := mustLogin(t, m, "web")
			second := mustLogin(t, m, "web")
			if err := storage.Delete(t.Context(), m.prefix+m.getTokenKey(second)); err != nil {
				t.Fatalf("Delete() error = %v", err)
			}
			if err := revoke(m); err != nil {
				t.Errorf("%s error = %v", name, err)
			}
			if m.IsLogin(t.Context(), first) {
				t.Error("the live token was not revoked")
			}
		})
	}
}

// The ban is in place before the first session is revoked, so no new login can
// slip in between.
// 撤销第一个会话之前封禁就已生效，中间插不进新的登录。
func TestDisableBansBeforeRevoking(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	mustLogin(t, m, "web")
	var banned bool
	m.RegisterWithConfig(listener.EventLogout, listener.ListenerFunc(func(*listener.EventData) {
		banned = m.IsDisable(t.Context(), "u")
	}), listener.ListenerConfig{Async: false})
	if err := m.Disable(t.Context(), "u", time.Hour); err != nil {
		t.Fatalf("Disable() error = %v", err)
	}
	if !banned {
		t.Error("sessions were revoked before the ban was written")
	}
}
