package manager_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// cancelDriver rejects calls whose context is done, and can cancel the context
// right after the first write, like a client that disconnects mid-request.
// cancelDriver 拒绝 context 已结束的调用，并能在第一次写入后立即取消 context，
// 模拟请求中途断开的客户端。
type cancelDriver struct {
	adapter.Storage
	onWrite context.CancelFunc
}

func (d *cancelDriver) wrote() {
	if d.onWrite != nil {
		d.onWrite()
	}
}

func (d *cancelDriver) Get(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return d.Storage.Get(ctx, key)
}

func (d *cancelDriver) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer d.wrote()
	return d.Storage.Set(ctx, key, value, ttl)
}

func (d *cancelDriver) SetKeepTTL(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer d.wrote()
	return d.Storage.SetKeepTTL(ctx, key, value)
}

func (d *cancelDriver) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer d.wrote()
	return d.Storage.Delete(ctx, keys...)
}

func (d *cancelDriver) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	defer d.wrote()
	return d.Storage.Expire(ctx, key, ttl)
}

func (d *cancelDriver) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return d.Storage.TTL(ctx, key)
}

// A revocation that has started runs to completion, and one whose context is
// already done changes nothing and says so.
// 已经开始的注销执行到底；context 在开始前就已结束时不做任何改动并返回错误。
func TestRevocationSurvivesCancellation(t *testing.T) {
	revoke := map[string]func(*manager.Manager, context.Context, string) error{
		"Logout":          func(m *manager.Manager, ctx context.Context, _ string) error { return m.Logout(ctx, "1001") },
		"Kickout":         func(m *manager.Manager, ctx context.Context, _ string) error { return m.Kickout(ctx, "1001") },
		"Replaced":        func(m *manager.Manager, ctx context.Context, _ string) error { return m.Replaced(ctx, "1001") },
		"LogoutByToken":   func(m *manager.Manager, ctx context.Context, tk string) error { return m.LogoutByToken(ctx, tk) },
		"KickoutByToken":  func(m *manager.Manager, ctx context.Context, tk string) error { return m.KickoutByToken(ctx, tk) },
		"ReplacedByToken": func(m *manager.Manager, ctx context.Context, tk string) error { return m.ReplacedByToken(ctx, tk) },
	}
	for name, run := range revoke {
		t.Run(name, func(t *testing.T) {
			d := &cancelDriver{Storage: memory.NewStorage()}
			cfg := config.DefaultConfig()
			cfg.AutoRenew = false
			mgr := manager.NewManager(d, cfg)
			t.Cleanup(mgr.CloseManager)
			token, err := mgr.Login(t.Context(), "1001")
			require.NoError(t, err)

			done, stop := context.WithCancel(t.Context())
			stop()
			assert.ErrorIs(t, run(mgr, done, token), context.Canceled, "already cancelled")
			assert.True(t, mgr.IsLogin(t.Context(), token), "nothing may change")

			ctx, cancel := context.WithCancel(t.Context())
			d.onWrite = cancel
			require.NoError(t, run(mgr, ctx, token))
			d.onWrite = nil
			assert.False(t, mgr.IsLogin(t.Context(), token), "token must be revoked")
			got, err := mgr.GetTokenValue(t.Context(), "1001")
			assert.Error(t, err, "account mapping must be gone, got %q", got)
		})
	}
}

// Auto-renewal runs after the request is over, so it must not be bound to the
// request's cancellation.
// 自动续期在请求结束后才执行，不能受请求取消的影响。
func TestAutoRenewOutlivesRequest(t *testing.T) {
	d := &cancelDriver{Storage: memory.NewStorage()}
	cfg := config.DefaultConfig()
	cfg.Timeout = 3600
	cfg.MaxRefresh = 0
	cfg.RenewInterval = 0
	mgr := manager.NewManager(d, cfg)
	t.Cleanup(mgr.CloseManager)
	token, err := mgr.Login(t.Context(), "1001")
	require.NoError(t, err)

	key := cfg.KeyPrefix + manager.TokenKeyPrefix + token
	require.NoError(t, d.Storage.Expire(t.Context(), key, time.Minute))

	ctx, cancel := context.WithCancel(t.Context())
	require.True(t, mgr.IsLogin(ctx, token))
	cancel() // the request ends | 请求结束

	assert.Eventually(t, func() bool {
		ttl, err := d.Storage.TTL(t.Context(), key)
		return err == nil && ttl > time.Hour/2
	}, 2*time.Second, 10*time.Millisecond, "token was not renewed")
}
