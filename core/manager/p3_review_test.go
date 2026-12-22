package manager

import (
	"sync"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/config"
)

// expire drops a token and its account key, as their TTL running out would.
// expire 删除 Token 及账号键，模拟它们到期。
func expire(t *testing.T, m *Manager, token, device string) {
	t.Helper()
	if err := m.store.Delete(t.Context(), layout.Token(token), layout.Account("u", device)); err != nil {
		t.Fatal(err)
	}
}

// Each refresh-token sign-in owns its access token.
// 每次带刷新令牌的登录拥有独立的访问令牌。
func TestSecurity_S5_RefreshLoginsDoNotShare(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	a, err := m.LoginWithRefreshToken(t.Context(), "u", "web")
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.LoginWithRefreshToken(t.Context(), "u", "web")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessToken == b.AccessToken {
		t.Fatal("two sign-ins share one access token")
	}
	next, err := m.RefreshAccessToken(t.Context(), a.RefreshToken)
	if err != nil {
		t.Fatalf("first client cannot refresh: %v", err)
	}
	if next.AccessToken == b.AccessToken {
		t.Error("refresh handed out another client's access token")
	}
}

func TestSecurity_S5_RevocationAfterAccessTokenExpired(t *testing.T) {
	for name, revoke := range map[string]func(m *Manager, token string) error{
		"logout by token":  func(m *Manager, token string) error { return m.LogoutByToken(t.Context(), token) },
		"kickout by token": func(m *Manager, token string) error { return m.KickoutByToken(t.Context(), token) },
		"replace all":      func(m *Manager, _ string) error { return m.Replaced(t.Context(), "u") },
	} {
		m, _ := newReviewManager(t, func(c *config.Config) { c.ReplacedRange = config.ReplacedAllDevices })
		pair, err := m.LoginWithRefreshToken(t.Context(), "u", "app")
		if err != nil {
			t.Fatal(err)
		}
		expire(t, m, pair.AccessToken, "app")
		_ = revoke(m, pair.AccessToken) // may report the expired token | 可能报告 Token 已过期
		if _, err := m.RefreshAccessToken(t.Context(), pair.RefreshToken); err == nil {
			t.Errorf("%s: the refresh token still works", name)
		}
	}
}

// Concurrent logins agree on whom to evict, so the limit is filled, not emptied.
// 并发登录对淘汰对象看法一致，名额会被占满而不是清空。
func TestSecurity_S35_ConcurrentLoginsKeepASurvivor(t *testing.T) {
	for range 100 {
		m, _ := newReviewManager(t, func(c *config.Config) { c.IsShare, c.MaxLoginCount = false, 1 })
		var (
			wg     sync.WaitGroup
			tokens [4]string
		)
		for i := range tokens {
			wg.Go(func() {
				var err error
				if tokens[i], err = m.Login(t.Context(), "u"); err != nil {
					t.Errorf("Login() error = %v", err)
				}
			})
		}
		wg.Wait()
		live := 0
		for _, token := range tokens {
			if m.IsLogin(t.Context(), token) {
				live++
			}
		}
		if live != 1 {
			t.Fatalf("live sessions = %d, want 1", live)
		}
	}
}

func TestSecurity_S33_PermanentRememberMeStaysPermanent(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.RememberMeTimeout = config.NoLimit })
	token, err := m.LoginRememberMe(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoginByToken(t.Context(), "u", token); err != nil {
		t.Fatal(err)
	}
	if ttl, err := m.GetTokenTimeout(t.Context(), token); err != nil || ttl != -1 {
		t.Errorf("TTL = %d, %v; want -1", ttl, err)
	}
}

func TestSecurity_S10_LoginByTokenDoesNotThaw(t *testing.T) {
	m, st := newReviewManager(t, func(c *config.Config) { c.ActiveTimeout = 60 })
	token, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	stale := `{"loginId":"u","device":"default","createTime":1,"activeTime":1}`
	if err := st.SetKeepTTL(t.Context(), m.prefix+m.getTokenKey(token), stale); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(t.Context(), m.prefix+layout.Active(token)); err != nil {
		t.Fatal(err)
	}
	if err := m.LoginByToken(t.Context(), "u", token); err == nil || m.IsLogin(t.Context(), token) {
		t.Error("an idle session was revived")
	}
}
