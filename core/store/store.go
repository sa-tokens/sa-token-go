// Package store is the single entry point the core and its plugins use to reach
// a storage driver. It adds the key prefix, encodes values and turns driver
// specific answers into one set of errors.
//
// Package store 是核心与插件访问存储驱动的唯一入口：负责加键前缀、编解码值，
// 并把各驱动不同的应答归一成同一套错误。
//
// Every method takes a context and passes it to the driver.
// 所有方法都接收 context 并传给驱动。
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
)

// NoExpiry is the TTL of a key that never expires | 永不过期的键的 TTL
const NoExpiry = adapter.NoExpiry

// Store wraps a storage driver. Keys passed to it carry no prefix.
// Store 包装存储驱动；传给它的键不带前缀。
type Store struct {
	driver adapter.Storage
	prefix string
}

// New returns a Store that puts prefix, used verbatim, in front of every key.
// New 返回一个在所有键前拼接 prefix（原样使用）的 Store。
func New(driver adapter.Storage, prefix string) *Store {
	return &Store{driver: driver, prefix: prefix}
}

// Get returns the string stored at key, or an error matching adapter.ErrNotFound.
// Get 返回 key 处的字符串；键不存在时返回匹配 adapter.ErrNotFound 的错误。
func (s *Store) Get(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	value, err := s.driver.Get(ctx, s.prefix+key)
	if err != nil {
		return "", wrap(err)
	}
	return value, nil
}

// Exists reports whether key exists | 判断键是否存在
func (s *Store) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ok, err := s.driver.Exists(ctx, s.prefix+key)
	if err != nil {
		return false, wrap(err)
	}
	return ok, nil
}

// Set stores value; ttl <= 0 means no expiration | 写入键值；ttl <= 0 表示永不过期
func (s *Store) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return wrap(s.driver.Set(ctx, s.prefix+key, value, max(ttl, 0)))
}

// SetKeepTTL replaces the value and keeps the remaining TTL | 替换值并保留剩余 TTL
func (s *Store) SetKeepTTL(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return wrap(s.driver.SetKeepTTL(ctx, s.prefix+key, value))
}

// SetNX stores value only if key is absent and reports whether it did. It is
// atomic, which is what claims a one-time value.
// SetNX 仅当键不存在时写入并返回是否写入成功；操作是原子的，用于占用一次性值。
func (s *Store) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ok, err := s.driver.SetNX(ctx, s.prefix+key, value, ttl)
	return ok, wrap(err)
}

// GetDel reads and removes key in one atomic step, so only one caller gets it.
// GetDel 原子地读取并删除键，只有一个调用方能拿到值。
func (s *Store) GetDel(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	value, err := s.driver.GetDel(ctx, s.prefix+key)
	return value, wrap(err)
}

// Delete removes keys; missing keys are not an error | 删除键；键不存在不算错误
func (s *Store) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	full := make([]string, len(keys))
	for i, key := range keys {
		full[i] = s.prefix + key
	}
	return wrap(s.driver.Delete(ctx, full...))
}

// Expire resets the TTL of an existing key. ttl must be positive, so that a
// miscomputed lifetime cannot silently make a key permanent.
// Expire 重设已有键的 TTL。ttl 必须为正数，避免算错的有效期悄悄把键变成永久。
func (s *Store) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ttl <= 0 {
		return fmt.Errorf("store: expire: ttl must be positive, got %s", ttl)
	}
	return wrap(s.driver.Expire(ctx, s.prefix+key, ttl))
}

// TTL returns the remaining lifetime of key, NoExpiry for a persistent key, or
// an error matching adapter.ErrNotFound.
// TTL 返回剩余存活时间；永不过期返回 NoExpiry，键不存在返回匹配 adapter.ErrNotFound 的错误。
func (s *Store) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ttl, err := s.driver.TTL(ctx, s.prefix+key)
	if err != nil {
		return 0, wrap(err)
	}
	return ttl, nil
}

// Scan yields the keys matching pattern one at a time, without the prefix, and
// stops when ctx ends or the caller breaks out. A driver may yield a key twice.
// Scan 逐个产出匹配 pattern 的键（不带前缀）；ctx 结束或调用方跳出时停止。
// 驱动可能重复产出同一个键。
func (s *Store) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		if err := ctx.Err(); err != nil {
			yield("", err)
			return
		}
		for full, err := range s.driver.Scan(ctx, s.prefix+pattern) {
			if ctxErr := ctx.Err(); ctxErr != nil {
				yield("", ctxErr)
				return
			}
			if err != nil {
				yield("", wrap(err))
				return
			}
			if key, ok := strings.CutPrefix(full, s.prefix); ok && !yield(key, nil) {
				return
			}
		}
		// A driver may simply stop on cancellation; a partial result is not a success.
		// 驱动可能在取消时直接停止；不完整的结果不能当作成功。
		if err := ctx.Err(); err != nil {
			yield("", err)
		}
	}
}

// Keys collects Scan into a slice. Use it only where the result is known to be
// small, such as the account keys of one login id.
// Keys 把 Scan 的结果收集成切片；只用于结果确定很小的场合，例如单个账号的账号键。
func (s *Store) Keys(ctx context.Context, pattern string) ([]string, error) {
	var keys []string
	for key, err := range s.Scan(ctx, pattern) {
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// AddMember adds member to the set at key, see adapter.SetStore.SAdd. It does
// nothing when the driver has no sets.
// AddMember 向 key 处的集合添加成员，语义见 adapter.SetStore.SAdd；驱动不支持集合时什么也不做。
func (s *Store) AddMember(ctx context.Context, key, member string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sets, ok := s.driver.(adapter.SetStore)
	if !ok {
		return nil
	}
	err := sets.SAdd(ctx, s.prefix+key, member, max(ttl, 0))
	if errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return wrap(err)
}

// RemoveMembers removes members from the set at key | 从 key 处的集合删除成员
func (s *Store) RemoveMembers(ctx context.Context, key string, members ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sets, ok := s.driver.(adapter.SetStore)
	if !ok || len(members) == 0 {
		return nil
	}
	err := sets.SRem(ctx, s.prefix+key, members...)
	if errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return wrap(err)
}

// Members returns the set at key; supported is false when the driver has no sets.
// Members 返回 key 处的集合；驱动不支持集合时 supported 为 false。
func (s *Store) Members(ctx context.Context, key string) (members []string, supported bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	sets, ok := s.driver.(adapter.SetStore)
	if !ok {
		return nil, false, nil
	}
	members, err = sets.SMembers(ctx, s.prefix+key)
	if errors.Is(err, errors.ErrUnsupported) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, wrap(err)
	}
	return members, true, nil
}

// wrap passes a missing key through unchanged and marks every other failure as
// errs.ErrStorageUnavailable, so callers can fail closed. The key is never added
// to the message because keys embed tokens and API keys.
// wrap 原样返回「键不存在」，其余失败一律标记为 errs.ErrStorageUnavailable，
// 让调用方能够按「拒绝」处理。错误信息里不拼键名：键中带有 Token 和 API Key。
func wrap(err error) error {
	// A value of the wrong type is bad data, not an outage.
	// 值类型错误属于数据问题，不是后端故障。
	if err == nil || errors.Is(err, adapter.ErrNotFound) || errors.Is(err, errs.ErrInvalidValueType) {
		return err
	}
	return fmt.Errorf("%w: %w", errs.ErrStorageUnavailable, err)
}

// GetJSON reads key and decodes it into a T | 读取键并解码为 T
func GetJSON[T any](ctx context.Context, s *Store, key string) (T, error) {
	var out T
	raw, err := s.Get(ctx, key)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("store: decode: %w", err)
	}
	return out, nil
}

// SetJSON encodes value and stores it at key | 将 value 编码后写入 key
func SetJSON[T any](ctx context.Context, s *Store, key string, value T, ttl time.Duration) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("store: encode: %w", err)
	}
	return s.Set(ctx, key, string(data), ttl)
}

// Detach guards an operation that writes several keys. It fails when ctx is
// already done, so that nothing is changed; otherwise it returns a context that
// keeps the values of ctx but not its cancellation, so that the operation cannot
// stop half way, for example leaving a kicked-out token usable.
// Detach 用于要写多个键的操作。ctx 已经结束时返回错误，不做任何改动；否则返回
// 一个保留 ctx 中的值、但不受其取消影响的 context，避免操作停在中途，比如让
// 已被踢下线的 Token 仍然可用。
func Detach(ctx context.Context) (context.Context, error) {
	if err := ctx.Err(); err != nil {
		return ctx, wrap(err)
	}
	return context.WithoutCancel(ctx), nil
}
