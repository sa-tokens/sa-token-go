package adapter

import (
	"context"
	"errors"
	"io"
	"iter"
	"sync"
	"time"

	"github.com/sa-tokens/sa-token-go/core/errs"
)

// FromLegacy adapts a v0.2 driver to Storage. It exists for the transition only.
// FromLegacy 把 v0.2 驱动适配为 Storage，仅供过渡使用。
//
// SetNX, GetDel, SetKeepTTL and Expire are built from several v1 calls guarded
// by an in-process lock. They are NOT atomic across processes, so do not rely on
// the wrapper when several instances share one backend. The wrapped calls cannot
// be cancelled: ctx is only checked before they start.
// SetNX、GetDel、SetKeepTTL、Expire 由多次 v1 调用加进程内锁实现，跨进程并不原子，
// 多实例共享同一后端时不要依赖本包装。被包装的调用无法取消：ctx 只在调用前检查。
func FromLegacy(old LegacyStorage) Storage {
	return &legacyStorage{old: old}
}

type legacyStorage struct {
	old LegacyStorage

	// Plain writes hold the read lock and run concurrently; composed operations
	// hold the write lock so that no write lands between their steps.
	// 单步写持读锁可并发；组合操作持写锁，保证步骤之间没有其他写入。
	mu sync.RWMutex
}

// get reads the raw value and reports a nil value as ErrNotFound.
// get 读取原始值，nil 值视为 ErrNotFound。
func (l *legacyStorage) get(key string) (any, error) {
	value, err := l.old.Get(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, err
	case value == nil:
		return nil, ErrNotFound
	}
	return value, nil
}

func text(value any) (string, error) {
	switch v := value.(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	}
	return "", errs.ErrInvalidValueType
}

// Get implements Storage | 实现 Storage
func (l *legacyStorage) Get(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	value, err := l.get(key)
	if err != nil {
		return "", err
	}
	return text(value)
}

// Set implements Storage | 实现 Storage
func (l *legacyStorage) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.old.Set(key, value, max(ttl, 0))
}

// SetNX implements Storage | 实现 Storage
func (l *legacyStorage) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	_, err := l.get(key)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if err := l.old.Set(key, value, max(ttl, 0)); err != nil {
		return false, err
	}
	return true, nil
}

// SetKeepTTL implements Storage | 实现 Storage
func (l *legacyStorage) SetKeepTTL(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	// v1 drivers disagree on the error for a missing key, so look first.
	// 各 v1 驱动对不存在的键返回的错误不一致，因此先读一次。
	if _, err := l.get(key); err != nil {
		return err
	}
	return l.old.SetKeepTTL(key, value)
}

// GetDel implements Storage | 实现 Storage
func (l *legacyStorage) GetDel(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	value, err := l.get(key)
	if err != nil {
		return "", err
	}
	if err := l.old.Delete(key); err != nil {
		return "", err
	}
	return text(value)
}

// Delete implements Storage | 实现 Storage
func (l *legacyStorage) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.old.Delete(keys...)
}

// Exists implements Storage. It reads the key because the v1 Exists cannot
// report a failure.
// Exists 实现 Storage。v1 的 Exists 无法返回错误，因此这里用读取判断。
func (l *legacyStorage) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, err := l.get(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// Expire implements Storage | 实现 Storage
func (l *legacyStorage) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	value, err := l.get(key)
	if err != nil {
		return err
	}
	// Some v1 drivers delete the key on Expire(0), so rewrite it instead.
	// 部分 v1 驱动的 Expire(0) 会删除键，因此改为重写。
	if ttl <= 0 {
		return l.old.Set(key, value, 0)
	}
	return l.old.Expire(key, ttl)
}

// TTL implements Storage | 实现 Storage
func (l *legacyStorage) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ttl, err := l.old.TTL(key)
	if err != nil {
		return 0, err
	}
	// v1 drivers express the -1 and -2 sentinels in seconds or in nanoseconds.
	// v1 驱动用秒或纳秒表示 -1 与 -2 两个哨兵值。
	switch {
	case ttl >= 0:
		return ttl, nil
	case ttl == -1 || ttl == -time.Second:
		return NoExpiry, nil
	}
	return 0, ErrNotFound
}

// Scan implements Storage | 实现 Storage
func (l *legacyStorage) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		if err := ctx.Err(); err != nil {
			yield("", err)
			return
		}
		keys, err := l.old.Keys(pattern)
		if err != nil {
			yield("", err)
			return
		}
		for _, key := range keys {
			if !yield(key, nil) {
				return
			}
		}
	}
}

// Ping implements Storage | 实现 Storage
func (l *legacyStorage) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.old.Ping()
}

// Close closes the wrapped driver if it can be closed.
// Close 关闭被包装的驱动（如果它支持关闭）。
func (l *legacyStorage) Close() error {
	if c, ok := l.old.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
