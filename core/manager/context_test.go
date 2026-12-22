package manager_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

type ctxKey struct{}

// ctxRecorder notes the context of every read and honours cancellation, the way a
// networked driver does.
// ctxRecorder 记录每次读取拿到的 context，并像网络驱动一样响应取消。
type ctxRecorder struct {
	adapter.Storage
	seen []context.Context
}

func (r *ctxRecorder) Get(ctx context.Context, key string) (string, error) {
	r.seen = append(r.seen, ctx)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return r.Storage.Get(ctx, key)
}

// The caller's context must reach the storage driver, so that values travel with
// it and cancellation stops the call.
// 调用方的 context 必须到达存储驱动：上面携带的值随之传递，取消时调用随之停止。
func TestManagerPassesContextToStorage(t *testing.T) {
	rec := &ctxRecorder{Storage: memory.NewStorage()}
	cfg := config.DefaultConfig()
	cfg.AutoRenew = false
	mgr := manager.NewManager(rec, cfg)
	t.Cleanup(mgr.CloseManager)

	token, err := mgr.Login(t.Context(), "1001")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	rec.seen = nil
	if _, err := mgr.GetLoginID(context.WithValue(t.Context(), ctxKey{}, "trace"), token); err != nil {
		t.Fatalf("GetLoginID() error = %v", err)
	}
	if len(rec.seen) == 0 {
		t.Fatal("GetLoginID() did not read from storage")
	}
	for _, ctx := range rec.seen {
		if got := ctx.Value(ctxKey{}); got != "trace" {
			t.Errorf("driver received context value %v, want %q", got, "trace")
		}
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := mgr.GetLoginIDNotCheck(cancelled, token); !errors.Is(err, context.Canceled) {
		t.Errorf("GetLoginIDNotCheck(cancelled) error = %v, want context.Canceled in the chain", err)
	}
	// GetLoginID reports every failed check as ErrNotLogin, as it did before the
	// context was added; either way access is denied.
	// GetLoginID 把任何校验失败都报告为 ErrNotLogin（加 context 之前就是如此），
	// 结果都是拒绝访问。
	if _, err := mgr.GetLoginID(cancelled, token); !errors.Is(err, manager.ErrNotLogin) {
		t.Errorf("GetLoginID(cancelled) error = %v, want ErrNotLogin", err)
	}
	if mgr.IsLogin(cancelled, token) {
		t.Error("IsLogin(cancelled) = true, want false")
	}
}
