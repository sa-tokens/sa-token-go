package manager

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// interleaved runs hook right after the n-th read of a token record, which is
// where a concurrent kickout can land between a read and a write.
// interleaved 在第 n 次读取 Token 记录之后执行 hook，模拟并发踢下线正好落在读和写之间。
type interleaved struct {
	*memory.Storage
	left atomic.Int32
	hook func()
}

func (s *interleaved) Get(ctx context.Context, key string) (string, error) {
	value, err := s.Storage.Get(ctx, key)
	if strings.Contains(key, "token:") && s.left.Add(-1) == 0 {
		s.hook()
	}
	return value, err
}

// Renewing a token must not undo a kickout that happens at the same time.
// 续期不能撤销同时发生的踢下线。
func TestSecurity_S32_RenewalDoesNotReviveRevokedToken(t *testing.T) {
	for name, tc := range map[string]struct {
		read  int32 // Token read after which the kickout lands | 第几次读取之后踢下线
		renew func(*Manager, string)
	}{
		"touch":   {1, func(m *Manager, tk string) { _ = m.UpdateLastActiveToNow(t.Context(), tk) }},
		"refresh": {1, func(m *Manager, tk string) { _ = m.LoginByToken(t.Context(), "u", tk) }},
		// The first read is the check itself, the second the background renewal.
		// 第一次读取是校验本身，第二次是后台续期。
		"background": {2, func(m *Manager, tk string) { m.IsLogin(t.Context(), tk) }},
	} {
		t.Run(name, func(t *testing.T) {
			storage := &interleaved{Storage: memory.NewStorage()}
			cfg := config.DefaultConfig()
			cfg.MaxRefresh = config.NoLimit // renew on every check | 每次校验都续期
			m := NewManager(storage, cfg)
			t.Cleanup(m.CloseManager)
			token := mustLogin(t, m, "web")

			done := make(chan struct{})
			storage.hook = func() {
				defer close(done)
				if err := m.KickoutByToken(t.Context(), token); err != nil {
					t.Errorf("KickoutByToken() error = %v", err)
				}
			}
			storage.left.Store(tc.read)
			tc.renew(m, token)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("the renewal never read the token")
			}
			// Let the renewal finish its writes | 等续期写完
			time.Sleep(100 * time.Millisecond)

			if _, err := m.GetTokenInfo(t.Context(), token); !errors.Is(err, errs.ErrKickedOut) {
				t.Errorf("GetTokenInfo() error = %v, want kicked out", err)
			}
		})
	}
}
