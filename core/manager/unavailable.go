package manager

import (
	"context"
	"iter"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// unavailableStorage is the storage of a Manager that could not be built. Every
// operation fails with err, so authentication fails closed instead of panicking.
// unavailableStorage 是构造失败的 Manager 使用的存储。所有操作都返回 err，
// 鉴权因此一律按失败处理，而不是 panic。
type unavailableStorage struct{ err error }

var _ adapter.Storage = unavailableStorage{}

// Get implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Get(context.Context, string) (string, error) { return "", u.err }

// Set implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Set(context.Context, string, string, time.Duration) error { return u.err }

// SetNX implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) SetNX(context.Context, string, string, time.Duration) (bool, error) {
	return false, u.err
}

// SetKeepTTL implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) SetKeepTTL(context.Context, string, string) error { return u.err }

// GetDel implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) GetDel(context.Context, string) (string, error) { return "", u.err }

// Delete implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Delete(context.Context, ...string) error { return u.err }

// Exists implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Exists(context.Context, string) (bool, error) { return false, u.err }

// Expire implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Expire(context.Context, string, time.Duration) error { return u.err }

// TTL implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) TTL(context.Context, string) (time.Duration, error) { return 0, u.err }

// Ping implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Ping(context.Context) error { return u.err }

// Scan implements adapter.Storage | 实现 adapter.Storage
func (u unavailableStorage) Scan(context.Context, string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) { yield("", u.err) }
}
