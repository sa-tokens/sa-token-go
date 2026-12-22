package keys_test

import (
	"context"
	"iter"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// recorder remembers every key and pattern the core hands to the driver.
// recorder 记录核心代码传给驱动的每一个键和匹配模式。
type recorder struct {
	adapter.Storage

	mu   sync.Mutex
	seen []string
}

func (r *recorder) note(keys ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, keys...)
}

func (r *recorder) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	r.note(key)
	return r.Storage.Set(ctx, key, value, ttl)
}

func (r *recorder) SetKeepTTL(ctx context.Context, key, value string) error {
	r.note(key)
	return r.Storage.SetKeepTTL(ctx, key, value)
}

func (r *recorder) Get(ctx context.Context, key string) (string, error) {
	r.note(key)
	return r.Storage.Get(ctx, key)
}

func (r *recorder) Delete(ctx context.Context, keys ...string) error {
	r.note(keys...)
	return r.Storage.Delete(ctx, keys...)
}

func (r *recorder) Exists(ctx context.Context, key string) (bool, error) {
	r.note(key)
	return r.Storage.Exists(ctx, key)
}

func (r *recorder) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	r.note(pattern)
	return r.Storage.Scan(ctx, pattern)
}

func (r *recorder) TTL(ctx context.Context, key string) (time.Duration, error) {
	r.note(key)
	return r.Storage.TTL(ctx, key)
}

func (r *recorder) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	r.note(key)
	return r.Storage.SetNX(ctx, key, value, ttl)
}

func (r *recorder) GetDel(ctx context.Context, key string) (string, error) {
	r.note(key)
	return r.Storage.GetDel(ctx, key)
}

// check fails when any wanted key was never used by op.
// check 在某个期望的键没有被 op 使用时让测试失败。
func (r *recorder) check(t *testing.T, name string, op func(), want ...string) {
	t.Helper()

	r.mu.Lock()
	r.seen = nil
	r.mu.Unlock()

	op()

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, key := range want {
		if !slices.Contains(r.seen, key) {
			t.Errorf("%s: key %q not used; got:\n  %s", name, key, strings.Join(r.seen, "\n  "))
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestKeyLayout pins the exact keys written by v0.2.4. Changing any of them
// orphans data already stored by deployed applications.
// TestKeyLayout 固定 v0.2.4 实际使用的键名；改动任何一个都会让线上已有数据失联。
func TestKeyLayout(t *testing.T) {
	rec := &recorder{Storage: memory.NewStorage()}
	cfg := config.DefaultConfig()
	cfg.KeyPrefix = "p:"
	cfg.IsPrintBanner = false
	cfg.AutoRenew = false
	cfg.MaxLoginCount = 5
	cfg.IsShare = false
	m := manager.NewManager(rec, cfg)

	var tok string
	rec.check(t, "login", func() {
		var err error
		tok, err = m.Login(t.Context(), "u1", "web")
		must(t, err)
	}, "p:account:u1:web", "p:session:u1", "p:account:u1:*")
	rec.check(t, "lookup", func() { must(t, m.CheckLogin(t.Context(), tok)) }, "p:token:"+tok)
	rec.check(t, "activity", func() { must(t, m.UpdateLastActiveToNow(t.Context(), tok)) }, "p:active:"+tok)

	rec.check(t, "terminals", func() {
		_, err := m.GetTerminalListByLoginID(t.Context(), "u1")
		must(t, err)
	}, "p:account:u1:*")
	rec.check(t, "search tokens", func() {
		_, err := m.SearchTokenValue(t.Context(), "", 0, 10, true)
		must(t, err)
	}, "p:token:*")
	rec.check(t, "search sessions", func() {
		_, err := m.SearchSessionID(t.Context(), "", 0, 10, true)
		must(t, err)
	}, "p:session:*")
	rec.check(t, "search token sessions", func() {
		_, err := m.SearchTokenSessionID(t.Context(), "", 0, 10, true)
		must(t, err)
	}, "p:token-session:*")

	rec.check(t, "token session", func() {
		s, err := m.GetTokenSession(t.Context(), tok, true)
		must(t, err)
		must(t, s.Set(t.Context(), "k", "v"))
	}, "p:token-session:"+tok)

	rec.check(t, "safe", func() {
		must(t, m.OpenSafe(t.Context(), tok, "pay", 60))
		m.IsSafe(t.Context(), tok, "pay")
	}, "p:safe:pay:"+tok)

	rec.check(t, "disable", func() {
		must(t, m.Disable(t.Context(), "u2", time.Minute))
	}, "p:disable:u2", "p:account:u2:*")
	rec.check(t, "disable service", func() {
		must(t, m.DisableLevel(t.Context(), "u2", "comment", 1, time.Minute))
	}, "p:disable:comment:u2")

	rec.check(t, "nonce", func() { m.VerifyNonce(t.Context(), "abc") }, "p:nonce:abc")

	sign := security.NewSignTemplate(rec, "p:", time.Minute)
	rec.check(t, "sign nonce", func() {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		sig := sign.Sign(map[string]string{"nonce": "n1", "timestamp": ts}, "s")
		must(t, sign.VerifySign(t.Context(), map[string]string{}, "s", ts, "n1", sig, 0))
	}, "p:sign:nonce:n1")

	// exists asks the driver directly, for keys that embed a generated value.
	// exists 直接向驱动查询，用于键里含有随机生成值的场景。
	exists := func(key string) {
		t.Helper()
		if !storagetest.Has(rec.Storage, key) {
			t.Errorf("key %q missing", key)
		}
	}

	info, err := m.LoginWithRefreshToken(t.Context(), "u3", "web")
	must(t, err)
	exists("p:refresh:" + info.RefreshToken)
	exists("p:token:" + info.AccessToken)

	temp, err := m.CreateTempToken(t.Context(), "u1", 60, "")
	must(t, err)
	exists("p:temp:" + temp.Token)

	apiKey, err := m.CreateApiKey(t.Context(), "u1", "t", 60, "")
	must(t, err)
	exists("p:apikey:" + apiKey.Key)

	same := security.NewSameTokenTemplate(rec, "p:", time.Minute)
	rec.check(t, "same token", func() {
		_, err := same.GetToken(t.Context())
		must(t, err)
		_, err = same.RefreshToken(t.Context())
		must(t, err)
	}, "p:var:same-token", "p:var:past-same-token")

	srv := oauth2.NewOAuth2Server(rec, "p:")
	must(t, srv.RegisterClient(&oauth2.Client{
		ClientID:     "c1",
		ClientSecret: "s1",
		RedirectURIs: []string{"https://a.test/cb"},
		GrantTypes:   []oauth2.GrantType{oauth2.GrantTypeAuthorizationCode},
		Scopes:       []string{"read"},
	}))
	code, err := srv.GenerateAuthorizationCode(t.Context(), "c1", "https://a.test/cb", "u1", []string{"read"})
	must(t, err)
	exists("p:oauth2:code:" + code.Code)
	at, err := srv.ExchangeCodeForToken(t.Context(), code.Code, "c1", "s1", "https://a.test/cb")
	must(t, err)
	exists("p:oauth2:token:" + at.Token)
	exists("p:oauth2:refresh:" + at.RefreshToken)

	tmpl := oauth2.NewOAuth2Template(rec, "p:", nil)
	rec.check(t, "grant scope", func() {
		must(t, tmpl.SaveGrantScope(t.Context(), "u1", "c1", []string{"read"}))
	}, "p:oauth2:grantScope:c1:u1")
}

// TestKeyLayout_EmptyPrefix pins that an empty prefix means the default one.
// TestKeyLayout_EmptyPrefix 固定：前缀为空等同于默认前缀。
func TestKeyLayout_EmptyPrefix(t *testing.T) {
	rec := &recorder{Storage: memory.NewStorage()}
	cfg := config.DefaultConfig()
	cfg.KeyPrefix = ""
	cfg.IsPrintBanner = false
	m := manager.NewManager(rec, cfg)

	rec.check(t, "login", func() {
		_, err := m.Login(t.Context(), "u1", "web")
		must(t, err)
	}, "satoken:account:u1:web", "satoken:session:u1")
}
