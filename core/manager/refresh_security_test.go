package manager

import (
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
)

func refreshLogin(t *testing.T, m *Manager) (access, refresh string) {
	t.Helper()
	info, err := m.LoginWithRefreshToken(t.Context(), "u", "web")
	if err != nil {
		t.Fatalf("LoginWithRefreshToken() error = %v", err)
	}
	return info.AccessToken, info.RefreshToken
}

// A refresh signs in the new access token, retires the old one and rotates the
// refresh token; replaying the old one ends the whole chain.
// 刷新后新访问令牌可用、旧的作废、refresh token 轮换；重放旧 refresh token 会终结整条链。
func TestSecurity_S5_RefreshRotates(t *testing.T) {
	// Strict mode: any second presentation is a replay | 严格模式：再次出示即重放
	m, _ := newReviewManager(t, func(c *config.Config) { c.RefreshReuseGrace = 0 })
	access, refresh := refreshLogin(t, m)
	next, err := m.RefreshAccessToken(t.Context(), refresh)
	if err != nil {
		t.Fatalf("RefreshAccessToken() error = %v", err)
	}
	if !m.IsLogin(t.Context(), next.AccessToken) {
		t.Error("the new access token is not signed in")
	}
	if m.IsLogin(t.Context(), access) {
		t.Error("the old access token is still signed in")
	}
	if next.RefreshToken == refresh {
		t.Error("the refresh token was not rotated")
	}
	if _, err := m.RefreshAccessToken(t.Context(), refresh); err == nil {
		t.Error("a used refresh token was accepted")
	}
	if _, err := m.RefreshAccessToken(t.Context(), next.RefreshToken); err == nil {
		t.Error("the chain survived a replayed refresh token")
	}
	if m.IsLogin(t.Context(), next.AccessToken) {
		t.Error("the session survived a replayed refresh token")
	}
}

// Signing out, kicking out and banning end the refresh token too.
// 登出、踢下线、封禁同时终结 refresh token。
func TestSecurity_S5_RevocationReachesRefreshToken(t *testing.T) {
	for name, end := range map[string]func(*Manager, string) error{
		"logout":   func(m *Manager, _ string) error { return m.Logout(t.Context(), "u", "web") },
		"by token": func(m *Manager, a string) error { return m.LogoutByToken(t.Context(), a) },
		"kickout":  func(m *Manager, _ string) error { return m.Kickout(t.Context(), "u", "web") },
		"ban then untie": func(m *Manager, _ string) error {
			if err := m.Disable(t.Context(), "u", time.Hour); err != nil {
				return err
			}
			return m.Untie(t.Context(), "u")
		},
		// The access token has already expired when the device signs out.
		// 设备登出时访问令牌已经过期。
		"logout after expiry": func(m *Manager, a string) error {
			if err := m.storage.Delete(t.Context(), m.prefix+m.getTokenKey(a), m.prefix+"account:u:web"); err != nil {
				return err
			}
			return m.Logout(t.Context(), "u", "web")
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := newReviewManager(t, func(*config.Config) {})
			access, refresh := refreshLogin(t, m)
			if err := end(m, access); err != nil {
				t.Fatalf("%s error = %v", name, err)
			}
			if _, err := m.RefreshAccessToken(t.Context(), refresh); err == nil {
				t.Errorf("the refresh token survived %s", name)
			}
		})
	}
}
