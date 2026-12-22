package manager

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
)

// An idle session is refused by the login check itself, and using it keeps it alive.
// 空闲会话由登录检查本身拒绝；使用中的会话保持有效。
func TestSecurity_S10_IdleSessionIsRefused(t *testing.T) {
	m, st := newReviewManager(t, func(c *config.Config) { c.ActiveTimeout = 60 })
	token, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if !m.IsLogin(t.Context(), token) {
		t.Fatal("a fresh session must be valid")
	}
	stale := `{"loginId":"u","device":"default","createTime":1,"activeTime":1}`
	if err := st.SetKeepTTL(t.Context(), m.prefix+m.getTokenKey(token), stale); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(t.Context(), m.prefix+layout.Active(token)); err != nil {
		t.Fatal(err)
	}
	if m.IsLogin(t.Context(), token) {
		t.Error("idle session accepted")
	}
}

func TestSecurity_S18_SessionWritesKeepLifetime(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.Timeout = 3600 })
	if _, err := m.Login(t.Context(), "u"); err != nil {
		t.Fatal(err)
	}
	sess, err := m.GetSession(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Set(t.Context(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	if ttl, err := m.GetSessionTimeout(t.Context(), "u"); err != nil || ttl <= 0 {
		t.Errorf("session TTL = %d, %v; want the remaining lifetime", ttl, err)
	}
}

func TestSecurity_S23_LoginByTokenChecksAccount(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	token, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoginByToken(t.Context(), "someone-else", token); err == nil {
		t.Error("another account's token was accepted")
	}
	if err := m.LoginByToken(t.Context(), "u", token); err != nil {
		t.Errorf("own token refused: %v", err)
	}
}

func TestSecurity_S26_PageBeyondTheEndIsEmpty(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	if _, err := m.Login(t.Context(), "u"); err != nil {
		t.Fatal(err)
	}
	for name, search := range map[string]func() ([]string, error){
		"token":   func() ([]string, error) { return m.SearchTokenValue(t.Context(), "", 5, 10, true) },
		"session": func() ([]string, error) { return m.SearchSessionID(t.Context(), "", 5, 10, true) },
	} {
		if got, err := search(); err != nil || len(got) != 0 {
			t.Errorf("%s: page past the end = %v, %v; want empty", name, got, err)
		}
	}
}

// A ban holds even for a token that was not revoked with it.
// 即使令牌没有随封禁一起撤销，封禁也生效。
func TestSecurity_S27_BannedAccountIsNotLoggedIn(t *testing.T) {
	m, st := newReviewManager(t, func(*config.Config) {})
	token, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set(t.Context(), m.prefix+m.disabled.Key("u"), "1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if m.IsLogin(t.Context(), token) || m.CheckLogin(t.Context(), token) == nil {
		t.Error("banned account is still logged in")
	}
}

func TestSecurity_S28_PrefixedTokenAtEveryEntryPoint(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.TokenPrefix = "Bearer " })
	token, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	prefixed := "Bearer " + token
	if ttl, err := m.GetTokenTimeout(t.Context(), prefixed); err != nil || ttl <= 0 {
		t.Errorf("GetTokenTimeout = %d, %v", ttl, err)
	}
	if err := m.OpenSafe(t.Context(), prefixed, "pay", 60); err != nil {
		t.Fatal(err)
	}
	if !m.IsSafe(t.Context(), token, "pay") {
		t.Error("safe state stored under the prefixed token")
	}
	sess, err := m.GetTokenSession(t.Context(), prefixed, true)
	if err != nil || strings.HasPrefix(sess.ID, "Bearer") {
		t.Errorf("token session = %+v, %v", sess, err)
	}
	if err := m.LogoutByToken(t.Context(), prefixed); err != nil {
		t.Fatal(err)
	}
	if m.IsLogin(t.Context(), token) {
		t.Error("still logged in after LogoutByToken with a prefix")
	}
}

func TestSecurity_S33_RememberMeLifetimeSurvivesRenewal(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) {
		c.Timeout, c.RememberMeTimeout, c.MaxRefresh, c.RenewInterval = 100, 5000, config.NoLimit, config.NoLimit
	})
	token, err := m.LoginRememberMe(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	m.IsLogin(t.Context(), token) // schedules a renewal | 触发续期
	time.Sleep(100 * time.Millisecond)
	if ttl, _ := m.GetTokenTimeout(t.Context(), token); ttl < 4000 {
		t.Errorf("TTL after renewal = %d, want about 5000", ttl)
	}
}

func TestSecurity_S34_SharingKeepsTheRememberMeChoice(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	short, err := m.Login(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	long, err := m.LoginRememberMe(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if long == short {
		t.Error("remember-me login reused the ordinary token")
	}
}

func TestSecurity_S34_ReplacedRangeAllDevices(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) {
		c.IsConcurrent, c.ReplacedRange = false, config.ReplacedAllDevices
	})
	web, err := m.Login(t.Context(), "u", "web")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login(t.Context(), "u", "app"); err != nil {
		t.Fatal(err)
	}
	if m.IsLogin(t.Context(), web) {
		t.Error("the other device is still signed in")
	}
}

func TestSecurity_S35_ConcurrentLoginsRespectTheLimit(t *testing.T) {
	m, _ := newReviewManager(t, func(c *config.Config) { c.IsShare, c.MaxLoginCount = false, 2 })
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := m.Login(t.Context(), "u"); err != nil {
				t.Errorf("Login() error = %v", err)
			}
		})
	}
	wg.Wait()
	tokens, err := m.GetTokenValueListByLoginID(t.Context(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) > 2 {
		t.Errorf("%d sessions, want at most 2", len(tokens))
	}
}
