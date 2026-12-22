package memory

import (
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"sync"
	"testing"
	"time"
)

// TestConcurrentReadWhileMutatingInPlace guards against reading an item outside
// the lock while SetKeepTTL and Expire modify it in place. It only fails under
// the race detector, so it must be run with -race.
// TestConcurrentReadWhileMutatingInPlace 防止在锁外读取条目，而 SetKeepTTL 与 Expire
// 同时原地修改它。该用例只有在竞态检测器下才会失败，必须配合 -race 运行。
func TestConcurrentReadWhileMutatingInPlace(t *testing.T) {
	storage := NewStorage()

	const key = "k"
	if err := storage.Set(t.Context(), key, "v0", time.Minute); err != nil {
		t.Fatalf("Set(%q) = %v, want nil", key, err)
	}

	const rounds = 500
	var wg sync.WaitGroup

	// Writers that mutate the stored item in place | 原地修改条目的写入方
	wg.Go(func() {
		for range rounds {
			_ = storage.SetKeepTTL(t.Context(), key, "v1")
		}
	})
	wg.Go(func() {
		for range rounds {
			_ = storage.Expire(t.Context(), key, time.Minute)
		}
	})

	// Readers that used to inspect the item after unlocking | 过去在解锁后才检查条目的读取方
	wg.Go(func() {
		for range rounds {
			_, _ = storage.Get(t.Context(), key)
		}
	})
	wg.Go(func() {
		for range rounds {
			_ = storagetest.Has(storage, key)
		}
	})
	wg.Go(func() {
		for range rounds {
			_, _ = storage.TTL(t.Context(), key)
		}
	})

	wg.Wait()

	got, err := storage.Get(t.Context(), key)
	if err != nil {
		t.Fatalf("Get(%q) = %v, want nil", key, err)
	}
	if got != "v1" {
		t.Errorf("Get(%q) = %v, want %q", key, got, "v1")
	}
}
