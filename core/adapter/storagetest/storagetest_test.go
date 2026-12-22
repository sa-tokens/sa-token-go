package storagetest_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// TestRunOnMemory runs the suite against the reference driver, which also
// keeps the suite itself honest.
// TestRunOnMemory 用参考驱动运行套件，同时也验证了套件自身。
func TestRunOnMemory(t *testing.T) {
	storagetest.Run(t, func(*testing.T) adapter.Storage {
		return memory.NewStorage()
	})
}

// TestRunOnFaultyWithoutFaults checks that the wrapper is transparent until a
// failure is configured.
// TestRunOnFaultyWithoutFaults 验证在配置故障之前，包装器是透明的。
func TestRunOnFaultyWithoutFaults(t *testing.T) {
	storagetest.Run(t, func(*testing.T) adapter.Storage {
		return storagetest.NewFaulty(memory.NewStorage())
	})
}

// v1 is a LegacyStorage built on the in-memory driver that keeps the oddities of
// the v0.2 Redis driver: nanosecond TTL sentinels, no error for a missing key in
// TTL and Expire, and Expire(0) deleting the key.
// v1 是基于内存驱动的 LegacyStorage，保留 v0.2 Redis 驱动的怪癖：TTL 哨兵用纳秒、
// TTL 与 Expire 对不存在的键不报错、Expire(0) 删除键。
type v1 struct{ inner adapter.Storage }

var ctx = context.Background()

func (l v1) Set(key string, value any, ttl time.Duration) error {
	return l.inner.Set(ctx, key, value.(string), ttl)
}

func (l v1) SetKeepTTL(key string, value any) error {
	return l.inner.SetKeepTTL(ctx, key, value.(string))
}

func (l v1) Get(key string) (any, error) {
	value, err := l.inner.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	return value, nil
}

func (l v1) Delete(keys ...string) error { return l.inner.Delete(ctx, keys...) }

func (l v1) Exists(key string) bool { return storagetest.Has(l.inner, key) }

func (l v1) Keys(pattern string) ([]string, error) {
	var keys []string
	for key, err := range l.inner.Scan(ctx, pattern) {
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func (l v1) Expire(key string, ttl time.Duration) error {
	if ttl <= 0 {
		return l.inner.Delete(ctx, key)
	}
	if err := l.inner.Expire(ctx, key, ttl); !errors.Is(err, adapter.ErrNotFound) {
		return err
	}
	return nil
}

func (l v1) TTL(key string) (time.Duration, error) {
	ttl, err := l.inner.TTL(ctx, key)
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		return -2, nil
	case ttl == adapter.NoExpiry:
		return -1, nil
	}
	return ttl, err
}

func (l v1) Clear() error { return errors.New("not supported") }

func (l v1) Ping() error { return l.inner.Ping(ctx) }

// TestRunOnFromLegacy checks that the adapter hides the oddities of v1 drivers.
// TestRunOnFromLegacy 验证适配层能抹平 v1 驱动的怪癖。
func TestRunOnFromLegacy(t *testing.T) {
	storagetest.Run(t, func(*testing.T) adapter.Storage {
		return adapter.FromLegacy(v1{memory.NewStorage()})
	})
}

func TestFaulty(t *testing.T) {
	errDown := errors.New("storage down")
	f := storagetest.NewFaulty(memory.NewStorage())
	if err := f.Set(t.Context(), "k", "v", 0); err != nil {
		t.Fatalf("Set() = %v, want nil", err)
	}

	f.Fail(storagetest.OpGet, errDown)
	if _, err := f.Get(t.Context(), "k"); !errors.Is(err, errDown) {
		t.Errorf("Get() error = %v, want %v", err, errDown)
	}
	if !storagetest.Has(f, "k") {
		t.Errorf("Has() = false, want true: only Get was made to fail")
	}
	if got := f.Calls(storagetest.OpGet); got != 1 {
		t.Errorf("Calls(OpGet) = %d, want 1", got)
	}

	f.FailAll(errDown)
	if err := f.Ping(t.Context()); !errors.Is(err, errDown) {
		t.Errorf("Ping() = %v, want %v", err, errDown)
	}
	if _, err := f.Exists(t.Context(), "k"); !errors.Is(err, errDown) {
		t.Errorf("Exists() = %v, want %v", err, errDown)
	}
	for _, err := range f.Scan(t.Context(), "*") {
		if !errors.Is(err, errDown) {
			t.Errorf("Scan() = %v, want %v", err, errDown)
		}
	}

	f.Heal()
	if got, err := f.Get(t.Context(), "k"); err != nil || got != "v" {
		t.Errorf("Get() after Heal = %q, %v, want %q, nil", got, err, "v")
	}
}
