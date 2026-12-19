package storagetest

import (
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
	OpKeys
	OpExpire
	OpTTL
	OpClear
	OpPing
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

var _ adapter.Storage = (*Faulty)(nil)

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
func (f *Faulty) Set(key string, value any, expiration time.Duration) error {
	if err := f.check(OpSet); err != nil {
		return err
	}
	return f.inner.Set(key, value, expiration)
}

// SetKeepTTL implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) SetKeepTTL(key string, value any) error {
	if err := f.check(OpSetKeepTTL); err != nil {
		return err
	}
	return f.inner.SetKeepTTL(key, value)
}

// Get implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Get(key string) (any, error) {
	if err := f.check(OpGet); err != nil {
		return nil, err
	}
	return f.inner.Get(key)
}

// Delete implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Delete(keys ...string) error {
	if err := f.check(OpDelete); err != nil {
		return err
	}
	return f.inner.Delete(keys...)
}

// Exists implements adapter.Storage. The current contract has no error result,
// so a failure is reported as false, exactly as the Redis driver does today.
// Exists 实现 adapter.Storage。当前契约没有错误返回值，
// 因此故障表现为 false，与 Redis 驱动现在的行为一致。
func (f *Faulty) Exists(key string) bool {
	if err := f.check(OpExists); err != nil {
		return false
	}
	return f.inner.Exists(key)
}

// Keys implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Keys(pattern string) ([]string, error) {
	if err := f.check(OpKeys); err != nil {
		return nil, err
	}
	return f.inner.Keys(pattern)
}

// Expire implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Expire(key string, expiration time.Duration) error {
	if err := f.check(OpExpire); err != nil {
		return err
	}
	return f.inner.Expire(key, expiration)
}

// TTL implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) TTL(key string) (time.Duration, error) {
	if err := f.check(OpTTL); err != nil {
		return 0, err
	}
	return f.inner.TTL(key)
}

// Clear implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Clear() error {
	if err := f.check(OpClear); err != nil {
		return err
	}
	return f.inner.Clear()
}

// Ping implements adapter.Storage | 实现 adapter.Storage
func (f *Faulty) Ping() error {
	if err := f.check(OpPing); err != nil {
		return err
	}
	return f.inner.Ping()
}
