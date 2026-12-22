package manager

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// hookStorage runs a hook once, just before the first matching operation, so that
// an interleaving can be reproduced exactly.
// hookStorage 在首个匹配的操作之前执行一次钩子，用于精确复现并发交错。
type hookStorage struct {
	*memory.Storage
	op, key string
	hook    func() error
}

// at arms the hook for op on a key containing key.
// at 为包含 key 的键上的 op 操作设置钩子。
func (h *hookStorage) at(op, key string, hook func() error) { h.op, h.key, h.hook = op, key, hook }

func (h *hookStorage) fire(op, key string) error {
	if h.hook == nil || h.op != op || !strings.Contains(key, h.key) {
		return nil
	}
	hook := h.hook
	h.hook = nil // The hook may use the storage itself | 钩子自己也会访问存储
	return hook()
}

func (h *hookStorage) Get(ctx context.Context, key string) (string, error) {
	if err := h.fire("get", key); err != nil {
		return "", err
	}
	return h.Storage.Get(ctx, key)
}

func (h *hookStorage) GetDel(ctx context.Context, key string) (string, error) {
	if err := h.fire("getdel", key); err != nil {
		return "", err
	}
	return h.Storage.GetDel(ctx, key)
}

func (h *hookStorage) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := h.fire("set", key); err != nil {
		return err
	}
	return h.Storage.Set(ctx, key, value, ttl)
}

func (h *hookStorage) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if err := h.fire("setnx", key); err != nil {
		return false, err
	}
	return h.Storage.SetNX(ctx, key, value, ttl)
}

func (h *hookStorage) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := h.fire("ttl", key); err != nil {
		return 0, err
	}
	return h.Storage.TTL(ctx, key)
}

func newHookManager(t *testing.T, edit func(*config.Config)) (*Manager, *hookStorage) {
	t.Helper()
	cfg := config.DefaultConfig()
	edit(cfg)
	st := &hookStorage{Storage: memory.NewStorage()}
	m := NewManager(st, cfg)
	t.Cleanup(m.CloseManager)
	// An unfired hook means the interleaving was not exercised.
	// 钩子未触发说明要测的交错并没有发生。
	t.Cleanup(func() {
		if st.hook != nil {
			t.Errorf("the %s hook on %q never ran", st.op, st.key)
		}
	})
	return m, st
}

// assertSignedOut fails when anything of the account is still usable.
// assertSignedOut 在账号仍有任何可用凭据时失败。
func assertSignedOut(t *testing.T, m *Manager, pairs ...*security.RefreshTokenInfo) {
	t.Helper()
	for _, p := range pairs {
		if p == nil {
			continue
		}
		if m.IsLogin(t.Context(), p.AccessToken) {
			t.Errorf("access token %s is still signed in", p.AccessToken)
		}
		if _, err := m.RefreshAccessToken(t.Context(), p.RefreshToken); err == nil {
			t.Error("a refresh token still works")
		}
	}
}

// A whole refresh that runs inside a sign-out must not leave a session behind.
// 在下线过程中完整执行的一次刷新，不能留下会话。
func TestSecurity_S5_RefreshInsideRevocation(t *testing.T) {
	ends := map[string]func(context.Context, *Manager) error{
		"logout":  func(ctx context.Context, m *Manager) error { return m.Logout(ctx, "u", "web") },
		"kickout": func(ctx context.Context, m *Manager) error { return m.Kickout(ctx, "u", "web") },
		"ban":     func(ctx context.Context, m *Manager) error { return m.Disable(ctx, "u", time.Hour) },
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			m, st := newHookManager(t, func(c *config.Config) { c.IsShare = false })
			_, refresh := refreshLogin(t, m)
			mustLogin(t, m, "web") // Takes over the account key | 占走账号键
			var next *security.RefreshTokenInfo
			st.at("get", "account:u:web", func() error {
				next, _ = m.RefreshAccessToken(t.Context(), refresh)
				return nil
			})
			if name == "ban" {
				st.at("get", "token:", func() error {
					next, _ = m.RefreshAccessToken(t.Context(), refresh)
					return nil
				})
			}
			if err := end(t.Context(), m); err != nil {
				t.Fatalf("%s error = %v", name, err)
			}
			assertSignedOut(t, m, next)
		})
	}
}

func TestSecurity_S5_LogoutByTokenAtCommit(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	access, refresh := refreshLogin(t, m)
	st.at("getdel", "refresh-of:", func() error {
		_ = m.LogoutByToken(t.Context(), access) // Reports an expired token | 报告令牌已不存在
		return nil
	})
	next, err := m.RefreshAccessToken(t.Context(), refresh)
	if err == nil {
		t.Error("the exchange survived a sign-out by token")
		assertSignedOut(t, m, next)
	}
}

func TestSecurity_S5_LostLogoutByTokenIsNotSuccess(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	access, refresh := refreshLogin(t, m)
	var next *security.RefreshTokenInfo
	st.at("get", "account:u:web", func() error {
		next = mustRefresh(t, m, refresh)
		return nil
	})
	if err := m.LogoutByToken(t.Context(), access); err == nil {
		t.Errorf("logout reported success although %s lives on", next.AccessToken)
	}
}

// A replay detected while an exchange fails stays detected.
// 换发失败期间发现的重放，不能被回滚撤销。
func TestSecurity_S5_RollbackKeepsChainRevoked(t *testing.T) {
	m, st := newHookManager(t, func(c *config.Config) { c.RefreshReuseGrace = 0 })
	_, first := refreshLogin(t, m)
	second := mustRefresh(t, m, first)
	st.at("getdel", "refresh-of:", func() error {
		_, _ = m.RefreshAccessToken(t.Context(), first)
		return errors.New("boom")
	})
	next, err := m.RefreshAccessToken(t.Context(), second.RefreshToken)
	if err == nil {
		t.Fatal("the exchange must fail")
	}
	assertSignedOut(t, m, second, next)
}

func TestSecurity_S5_RevokeSpentRefreshTokenEndsSignIn(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	_, first := refreshLogin(t, m)
	next := mustRefresh(t, m, first)
	if err := m.RevokeRefreshToken(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	assertSignedOut(t, m, next)
}

func TestSecurity_S5_RefreshInsideRevokeRefreshToken(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	_, refresh := refreshLogin(t, m)
	var next *security.RefreshTokenInfo
	st.at("getdel", "refresh-chain:", func() error {
		next = mustRefresh(t, m, refresh)
		return nil
	})
	if err := m.RevokeRefreshToken(t.Context(), refresh); err != nil {
		t.Fatal(err)
	}
	assertSignedOut(t, m, next)
}

func TestSecurity_S5_FailedExchangeDoesNotUndoLogout(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	access, refresh := refreshLogin(t, m)
	st.at("set", "account:u:web", func() error {
		if err := m.Logout(t.Context(), "u", "web"); err != nil {
			t.Error(err)
		}
		return errors.New("boom")
	})
	if _, err := m.RefreshAccessToken(t.Context(), refresh); err == nil {
		t.Fatal("the exchange must fail")
	}
	if m.IsLogin(t.Context(), access) {
		t.Error("the signed-out token came back")
	}
}

func TestSecurity_S5_ReplayRevocationCanBeRetried(t *testing.T) {
	m, st := newHookManager(t, func(c *config.Config) { c.RefreshReuseGrace = 0 })
	_, first := refreshLogin(t, m)
	next := mustRefresh(t, m, first)
	st.at("get", "refresh:"+next.RefreshToken, func() error { return errors.New("boom") })
	if _, err := m.RefreshAccessToken(t.Context(), first); err == nil {
		t.Fatal("the replay must fail")
	}
	_, _ = m.RefreshAccessToken(t.Context(), first)
	assertSignedOut(t, m, next)
}

func TestSecurity_S5_LogoutBetweenLoginAndPair(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	st.at("setnx", "refresh-epoch:", func() error {
		return m.Logout(t.Context(), "u", "web")
	})
	pair, err := m.LoginWithRefreshToken(t.Context(), "u", "web")
	if err == nil {
		assertSignedOut(t, m, pair)
	}
}

// An access token that expires during the exchange does not cost the sign-in.
// 换发途中访问令牌过期，不应丢失登录。
func TestSecurity_S5_ExpiryDuringExchange(t *testing.T) {
	m, st := newHookManager(t, func(*config.Config) {})
	access, refresh := refreshLogin(t, m)
	st.at("ttl", "token:"+access, func() error {
		return st.Storage.Delete(t.Context(), m.prefix+m.getTokenKey(access))
	})
	next := mustRefresh(t, m, refresh)
	if !m.IsLogin(t.Context(), next.AccessToken) {
		t.Error("the new access token is not signed in")
	}
}
