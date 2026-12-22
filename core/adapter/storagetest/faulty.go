package storagetest

import (
	"context"
	"errors"
	"iter"
	"sync"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// Op identifies one method of adapter.Storage.
// Op 标识 adapter.Storage 的一个方法。
type Op int

// Operations that can be made to fail | 可以被注入故障的操作
const (
	OpSet Op = iota + 1
	OpSetKeepTTL
	OpGet
	OpDelete
	OpExists
	OpScan
	OpExpire
	OpTTL
	OpPing
	OpSetNX
	OpGetDel
)

// Faulty wraps a storage and makes chosen operations fail on demand. It exists
// to test that callers treat a storage outage as a failure instead of silently
// deciding in the caller's favor.
//
// Faulty 包装一个存储，按需让指定操作失败。
// 它用来验证调用方把存储故障当作失败处理，而不是悄悄按「放行」处理。
type Faulty struct {
	inner adapter.Storage

	mu     sync.Mutex
	failOp map[Op]error
	all    error
	calls  map[Op]int
}

var (
	_ adapter.Storage  = (*Faulty)(nil)
	_ adapter.SetStore = (*Faulty)(nil)
)

// NewFaulty returns a wrapper around inner that behaves normally until a
// failure is configured.
// NewFaulty 返回 inner 的包装器；在配置故障之前，它的行为与 inner 完全一致。
func NewFaulty(inner adapter.Storage) *Faulty {
	return &Faulty{
		inner:  inner,
		failOp: make(map[Op]error),
		calls:  make(map[Op]int),
	}
}

// Fail makes op return err until Heal is called.
// Fail 让 op 一直返回 err，直到调用 Heal。
func (f *Faulty) Fail(op Op, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOp[op] = err
}

// FailAll makes every operation return err until Heal is called.
// FailAll 让所有操作都返回 err，直到调用 Heal。
func (f *Faulty) FailAll(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.all = err
}

// Heal removes every configured failure.
// Heal 清除所有已配置的故障。
func (f *Faulty) Heal() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.all = nil
	clear(f.failOp)
}

// Calls reports how many times op was invoked, failed calls included.
// Calls 返回 op 被调用的次数，包含失败的调用。
func (f *Faulty) Calls(op Op) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[op]
}

// check records the call and returns the failure configured for op, if any.
// check 记录一次调用，并返回为 op 配置的故障（如果有）。
func (f *Faulty) check(op Op) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[op]++
	if f.all != nil {
		return f.all
	}
	return f.failOp[op]
}

// Set implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := f.check(OpSet); err != nil {
		return err
	}
	return f.inner.Set(ctx, key, value, ttl)
}

// SetNX implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if err := f.check(OpSetNX); err != nil {
		return false, err
	}
	return f.inner.SetNX(ctx, key, value, ttl)
}

// SetKeepTTL implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) SetKeepTTL(ctx context.Context, key, value string) error {
	if err := f.check(OpSetKeepTTL); err != nil {
		return err
	}
	return f.inner.SetKeepTTL(ctx, key, value)
}

// Get implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Get(ctx context.Context, key string) (string, error) {
	if err := f.check(OpGet); err != nil {
		return "", err
	}
	return f.inner.Get(ctx, key)
}

// GetDel implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) GetDel(ctx context.Context, key string) (string, error) {
	if err := f.check(OpGetDel); err != nil {
		return "", err
	}
	return f.inner.GetDel(ctx, key)
}

// Delete implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Delete(ctx context.Context, keys ...string) error {
	if err := f.check(OpDelete); err != nil {
		return err
	}
	return f.inner.Delete(ctx, keys...)
}

// Exists implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Exists(ctx context.Context, key string) (bool, error) {
	if err := f.check(OpExists); err != nil {
		return false, err
	}
	return f.inner.Exists(ctx, key)
}

// Expire implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := f.check(OpExpire); err != nil {
		return err
	}
	return f.inner.Expire(ctx, key, ttl)
}

// TTL implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := f.check(OpTTL); err != nil {
		return 0, err
	}
	return f.inner.TTL(ctx, key)
}

// Ping implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Ping(ctx context.Context) error {
	if err := f.check(OpPing); err != nil {
		return err
	}
	return f.inner.Ping(ctx)
}

// Scan implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	if err := f.check(OpScan); err != nil {
		return func(yield func(string, error) bool) { yield("", err) }
	}
	return f.inner.Scan(ctx, pattern)
}

// sets returns the set capability of the wrapped driver.
// sets 返回被包装驱动的集合能力。
func (f *Faulty) sets() (adapter.SetStore, error) {
	sets, ok := f.inner.(adapter.SetStore)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	return sets, nil
}

// SAdd implements adapter.SetStore; it fails like Set | 实现 adapter.SetStore；故障随 Set
func (f *Faulty) SAdd(ctx context.Context, key, member string, ttl time.Duration) error {
	sets, err := f.sets()
	if err != nil {
		return err
	}
	if err := f.check(OpSet); err != nil {
		return err
	}
	return sets.SAdd(ctx, key, member, ttl)
}

// SRem implements adapter.SetStore; it fails like Delete | 实现 adapter.SetStore；故障随 Delete
func (f *Faulty) SRem(ctx context.Context, key string, members ...string) error {
	sets, err := f.sets()
	if err != nil {
		return err
	}
	if err := f.check(OpDelete); err != nil {
		return err
	}
	return sets.SRem(ctx, key, members...)
}

// SMembers implements adapter.SetStore; it fails like Get | 实现 adapter.SetStore；故障随 Get
func (f *Faulty) SMembers(ctx context.Context, key string) ([]string, error) {
	sets, err := f.sets()
	if err != nil {
		return nil, err
	}
	if err := f.check(OpGet); err != nil {
		return nil, err
	}
	return sets.SMembers(ctx, key)
}
