package manager

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

func mustRefresh(t *testing.T, m *Manager, refresh string) *security.RefreshTokenInfo {
	t.Helper()
	info, err := m.RefreshAccessToken(t.Context(), refresh)
	if err != nil {
		t.Fatalf("RefreshAccessToken() error = %v", err)
	}
	return info
}

// hookSessions runs code around Reissue | 在 Reissue 前后插入代码
type hookSessions struct {
	security.Sessions
	before, after func()
}

func (h hookSessions) Reissue(ctx context.Context, loginID, device, old string) (string, error) {
	if h.before != nil {
		h.before()
	}
	token, err := h.Sessions.Reissue(ctx, loginID, device, old)
	if h.after != nil {
		h.after()
	}
	return token, err
}

func TestSecurity_S5_RetryWithinGraceReturnsSamePair(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	_, refresh := refreshLogin(t, m)
	first := mustRefresh(t, m, refresh)
	again := mustRefresh(t, m, refresh)
	if *first != *again {
		t.Errorf("retry returned %+v, want %+v", again, first)
	}
	if !m.IsLogin(t.Context(), first.AccessToken) {
		t.Error("the retry ended the session")
	}
}

func TestSecurity_S5_ConcurrentRefreshKeepsSession(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	_, refresh := refreshLogin(t, m)
	for range 200 {
		var wg sync.WaitGroup
		results := make([]*security.RefreshTokenInfo, 4)
		for i := range results {
			wg.Go(func() {
				// Losers may be told the token is invalid | 落败者可能得到「令牌无效」
				info, err := m.RefreshAccessToken(t.Context(), refresh)
				if err != nil && !errors.Is(err, errs.ErrRefreshTokenInvalid) {
					t.Errorf("error = %v", err)
				}
				results[i] = info
			})
		}
		wg.Wait()
		var won *security.RefreshTokenInfo
		for _, info := range results {
			if info == nil {
				continue
			}
			if won != nil && *won != *info {
				t.Fatalf("two different pairs: %+v and %+v", won, info)
			}
			won = info
		}
		if won == nil || !m.IsLogin(t.Context(), won.AccessToken) {
			t.Fatal("the session was lost")
		}
		refresh = won.RefreshToken
	}
}

func TestSecurity_S5_ReuseAfterGraceRevokesChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := memory.NewStorage()
		defer st.Close()
		m := NewManager(st, config.DefaultConfig())
		defer m.CloseManager()
		_, refresh := refreshLogin(t, m)
		next := mustRefresh(t, m, refresh)
		time.Sleep(11 * time.Second)
		if _, err := m.RefreshAccessToken(t.Context(), refresh); !errors.Is(err, errs.ErrRefreshTokenInvalid) {
			t.Errorf("replay error = %v", err)
		}
		if m.IsLogin(t.Context(), next.AccessToken) {
			t.Error("the session survived a replay after the grace")
		}
	})
}

func TestSecurity_S5_RefreshKeepsTokenSessionAndFiresRefreshOnly(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.MaxLoginCount, c.IsShare = 1, false })
	access, refresh := refreshLogin(t, m)
	sess, err := m.GetTokenSession(t.Context(), access, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Set(t.Context(), "k", "v"); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var events []listener.Event
	m.eventManager.RegisterFunc(listener.EventAll, func(d *listener.EventData) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, d.Event)
	})
	next := mustRefresh(t, m, refresh)
	m.eventManager.Wait()

	mu.Lock()
	defer mu.Unlock()
	for _, e := range events {
		if e == listener.EventLogin || e == listener.EventLogout || e == listener.EventKickout {
			t.Errorf("refresh fired %s", e)
		}
	}
	if !strings.Contains(strings.Join(eventNames(events), ","), "refresh") {
		t.Errorf("events = %v, want refresh", events)
	}
	moved, err := m.GetTokenSession(t.Context(), next.AccessToken, false)
	if err != nil || moved == nil || moved.GetString("k") != "v" {
		t.Fatalf("Token-Session was not carried over: %v, %v", moved, err)
	}
	if moved.Token != next.AccessToken {
		t.Errorf("Token-Session still names %q", moved.Token)
	}
	if old, err := m.GetTokenSession(t.Context(), access, false); err != nil || old != nil {
		t.Errorf("old Token-Session remains: %v, %v", old, err)
	}
}

func eventNames(events []listener.Event) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = string(e)
	}
	return out
}

func TestSecurity_S5_EpochKeysExpire(t *testing.T) {
	m, st := newReviewManager(t, func(*config.Config) {})
	refreshLogin(t, m)
	for _, key := range []string{layout.RefreshEpoch("u"), layout.RefreshDeviceEpoch("u", "web")} {
		if ttl, err := st.TTL(t.Context(), m.prefix+key); err != nil || ttl <= 0 {
			t.Errorf("%s TTL = %v, %v; want a lifetime", key, ttl, err)
		}
	}
}

// A failing store never costs the user the sign-in, whichever write it is.
// 无论哪一种写入失败，用户都不会因此丢失登录。
func TestSecurity_S5_FailedExchangeCanBeRetried(t *testing.T) {
	ops := map[string]storagetest.Op{"set": storagetest.OpSet, "keep ttl": storagetest.OpSetKeepTTL, "get": storagetest.OpGet, "ttl": storagetest.OpTTL}
	for name, op := range ops {
		for _, activeTimeout := range []int64{-1, 600} {
			t.Run(name, func(t *testing.T) {
				st := storagetest.NewFaulty(memory.NewStorage())
				cfg := config.DefaultConfig()
				cfg.ActiveTimeout = activeTimeout
				m := NewManager(st, cfg)
				t.Cleanup(m.CloseManager)
				_, refresh := refreshLogin(t, m)

				boom := errors.New("boom")
				st.Fail(op, boom)
				_, err := m.RefreshAccessToken(t.Context(), refresh)
				st.Heal()
				if !errors.Is(err, boom) {
					t.Fatalf("error = %v, want the storage failure", err)
				}
				next := mustRefresh(t, m, refresh)
				if !m.IsLogin(t.Context(), next.AccessToken) {
					t.Error("the retried exchange is not signed in")
				}
			})
		}
	}
}

// A revocation that lands during the exchange wins, however it was addressed.
// 换发期间发生的撤销优先，无论按什么方式撤销。
func TestSecurity_S5_RevocationDuringRefreshWins(t *testing.T) {
	ends := map[string]func(context.Context, *Manager, string) error{
		"kick by token":   func(ctx context.Context, m *Manager, a string) error { return m.KickoutByToken(ctx, a) },
		"logout by token": func(ctx context.Context, m *Manager, a string) error { return m.LogoutByToken(ctx, a) },
		"logout":          func(ctx context.Context, m *Manager, _ string) error { return m.Logout(ctx, "u", "web") },
	}
	for name, end := range ends {
		for _, when := range []string{"before", "after"} {
			t.Run(name+" "+when, func(t *testing.T) {
				m, _ := newReviewManager(t, func(*config.Config) {})
				access, refresh := refreshLogin(t, m)
				var endErr error
				run := func() { endErr = end(t.Context(), m, access) }
				hooks := hookSessions{Sessions: refreshSessions{m}}
				if when == "before" {
					hooks.before = run
				} else {
					hooks.after = run
				}
				m.refreshManager.SetSessions(hooks)

				next, err := m.RefreshAccessToken(t.Context(), refresh)
				m.refreshManager.SetSessions(refreshSessions{m})
				if err == nil {
					// Allowed only if the revocation said it found nothing AND
					// still left no usable session behind.
					// 只有撤销方被告知没找到时才可能走到这里，而这里要求换发失败。
					t.Fatalf("exchange succeeded (%s) although revocation returned %v", next.AccessToken, endErr)
				}
			})
		}
	}
}

func TestSecurity_S5_ShortAccessTokenKeepsGrants(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Timeout = 3600
		st := memory.NewStorage()
		defer st.Close()
		m := NewManager(st, cfg)
		defer m.CloseManager()
		access, refresh := refreshLogin(t, m)
		if err := m.SetRoles(t.Context(), "u", []string{"admin"}); err != nil {
			t.Fatal(err)
		}
		plain := mustLogin(t, m, "web")
		if plain == access {
			t.Fatal("an ordinary login shared a refresh-token access token")
		}
		if err := m.LoginByToken(t.Context(), "u", access); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Hour)
		if m.IsLogin(t.Context(), access) {
			t.Error("the access token outlived RefreshAccessTimeout")
		}
		next := mustRefresh(t, m, refresh)
		if !m.IsLogin(t.Context(), next.AccessToken) || !m.HasRole(t.Context(), "u", "admin") {
			t.Error("sign-in or grants were lost between refreshes")
		}
	})
}

func TestSecurity_S5_IdleSessionCannotRefresh(t *testing.T) {
	for name, idle := range map[string]time.Duration{"token alive": time.Hour, "token expired": 3 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := config.DefaultConfig()
				cfg.ActiveTimeout = 600
				st := memory.NewStorage()
				defer st.Close()
				m := NewManager(st, cfg)
				defer m.CloseManager()
				_, refresh := refreshLogin(t, m)
				time.Sleep(idle)
				if _, err := m.RefreshAccessToken(t.Context(), refresh); !errors.Is(err, errs.ErrActiveTimeout) {
					t.Errorf("error = %v, want ErrActiveTimeout", err)
				}
			})
		})
	}
}

func TestSecurity_S5_RevokeRefreshTokenEndsAccessToken(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	access, refresh := refreshLogin(t, m)
	if err := m.RevokeRefreshToken(t.Context(), refresh); err != nil {
		t.Fatal(err)
	}
	if m.IsLogin(t.Context(), access) {
		t.Error("the access token survived")
	}
}

func TestSecurity_S5_PairFailureLeavesNoSession(t *testing.T) {
	st := storagetest.NewFaulty(memory.NewStorage())
	m := NewManager(st, config.DefaultConfig())
	t.Cleanup(m.CloseManager)
	boom := errors.New("boom")
	st.Fail(storagetest.OpSetNX, boom)
	if _, err := m.LoginWithRefreshToken(t.Context(), "u", "web"); !errors.Is(err, boom) {
		t.Fatalf("error = %v", err)
	}
	st.Heal()
	list, err := m.GetTokenValueListByLoginID(t.Context(), "u")
	if err != nil || len(list) != 0 {
		t.Errorf("tokens left = %v, %v", list, err)
	}
}

func TestSecurity_S5_RefreshTokenInfoHasNoInternalFields(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	info, err := m.LoginWithRefreshToken(t.Context(), "u", "web")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); strings.Contains(s, "chain") || strings.Contains(s, "epoch") {
		t.Errorf("internal fields exposed: %s", s)
	}
}

func TestSecurity_S5_ConfigValidation(t *testing.T) {
	for name, edit := range map[string]func(*config.Config){
		"negative lifetime": func(c *config.Config) { c.RefreshAccessTimeout = -1 },
		"refresh too short": func(c *config.Config) { c.RefreshTokenTimeout = c.RefreshAccessTimeout },
		"negative grace":    func(c *config.Config) { c.RefreshReuseGrace = -1 },
		"grace too long":    func(c *config.Config) { c.RefreshReuseGrace = 61 },
	} {
		cfg := config.DefaultConfig()
		edit(cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A hand-built Config that leaves the new fields unset stays valid.
	// 手工构造、未设置新字段的 Config 仍然有效。
	cfg := config.DefaultConfig()
	cfg.RefreshTokenTimeout, cfg.RefreshAccessTimeout, cfg.RefreshReuseGrace = 0, 0, 0
	if err := cfg.Validate(); err != nil {
		t.Errorf("unset refresh settings: %v", err)
	}
}
