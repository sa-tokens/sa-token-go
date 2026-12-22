package adapter

import (
	"context"
	"iter"
	"time"

	"github.com/sa-tokens/sa-token-go/core/errs"
)

// ErrNotFound reports a missing or expired key. A driver returns it, or an error
// wrapping it, so that the core can tell a missing key from a failing backend.
// ErrNotFound 表示键不存在或已过期。驱动应返回它或包装它的错误，
// 核心代码据此区分「键不存在」和「后端故障」。
var ErrNotFound = errs.ErrKeyNotFound

// NoExpiry is the TTL of a key that never expires.
// NoExpiry 是永不过期键的 TTL。
const NoExpiry time.Duration = -1

// Storage is the driver contract a storage backend implements.
// Storage 是存储后端需要实现的驱动契约。
//
// Implementations must be safe for concurrent use. A missing key, including an
// expired one, is reported with ErrNotFound, never with an empty value and a nil
// error. A driver that holds resources also implements io.Closer.
// 实现必须并发安全。键不存在（包括已过期）时必须返回 ErrNotFound，
// 不允许返回「空值 + nil 错误」。持有资源的驱动另外实现 io.Closer。
type Storage interface {
	// Get returns the value stored at key | 读取键对应的值
	Get(ctx context.Context, key string) (string, error)

	// Set stores value; ttl <= 0 means no expiration | 写入键值；ttl <= 0 表示永不过期
	Set(ctx context.Context, key, value string, ttl time.Duration) error

	// SetNX stores value only when key is absent and reports whether it did.
	// SetNX 仅当键不存在时写入，并返回是否写入成功。
	SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error)

	// SetKeepTTL replaces the value of an existing key and keeps its remaining
	// TTL. A missing key yields ErrNotFound and is not created.
	// SetKeepTTL 替换已有键的值并保留剩余 TTL。键不存在时返回 ErrNotFound 且不会创建。
	SetKeepTTL(ctx context.Context, key, value string) error

	// GetDel atomically reads and deletes key | 原子地读取并删除键
	GetDel(ctx context.Context, key string) (string, error)

	// Delete removes keys; missing keys are not an error | 删除键；键不存在不算错误
	Delete(ctx context.Context, keys ...string) error

	// Exists reports whether key exists | 判断键是否存在
	Exists(ctx context.Context, key string) (bool, error)

	// Expire resets the TTL of an existing key; ttl <= 0 makes it persistent.
	// A missing key yields ErrNotFound.
	// Expire 重设已有键的 TTL；ttl <= 0 改为永不过期。键不存在时返回 ErrNotFound。
	Expire(ctx context.Context, key string, ttl time.Duration) error

	// TTL returns the remaining lifetime of key, NoExpiry for a persistent key,
	// or ErrNotFound.
	// TTL 返回剩余存活时间；永不过期返回 NoExpiry，键不存在返回 ErrNotFound。
	TTL(ctx context.Context, key string) (time.Duration, error)

	// Scan yields the keys matching pattern, in which "*" matches any run of
	// characters. It stops after yielding an error.
	// Scan 逐个产出匹配 pattern 的键，"*" 匹配任意长度字符。产出错误后即结束。
	//
	// Scan is required while account lookups depend on it; bans and login limits
	// would silently stop working without it.
	// 账号查询依赖 Scan，因此它目前是必需方法；缺少它，封禁与登录数限制会静默失效。
	Scan(ctx context.Context, pattern string) iter.Seq2[string, error]

	// Ping checks connectivity | 检查存储是否可达
	Ping(ctx context.Context) error
}

// SetStore is an optional capability of a driver: a set of strings stored at one
// key. With it the core indexes the tokens of an account instead of scanning.
// SetStore 是驱动的可选能力：在一个键上存放字符串集合。
// 有了它，核心代码用索引记录账号的 Token，而不必扫描键空间。
//
// A wrapper whose underlying driver lacks sets returns errors.ErrUnsupported.
// 包装器在底层驱动不支持集合时返回 errors.ErrUnsupported。
type SetStore interface {
	// SAdd adds member and extends the lifetime of the set to at least ttl;
	// ttl <= 0 makes the set persistent. A lifetime is never shortened.
	// SAdd 添加成员，并把集合有效期至少延长到 ttl；ttl <= 0 改为永不过期。有效期只增不减。
	SAdd(ctx context.Context, key, member string, ttl time.Duration) error

	// SRem removes members; missing ones are not an error | 删除成员；不存在不算错误
	SRem(ctx context.Context, key string, members ...string) error

	// SMembers returns the members, none for a missing key | 返回全部成员；键不存在返回空
	SMembers(ctx context.Context, key string) ([]string, error)
}

// LegacyStorage is the driver contract of v0.2. Wrap an implementation with
// FromLegacy to use it.
// LegacyStorage 是 v0.2 的驱动契约，用 FromLegacy 包装后使用。
type LegacyStorage interface {
	Set(key string, value any, expiration time.Duration) error
	SetKeepTTL(key string, value any) error
	Get(key string) (any, error)
	Delete(keys ...string) error
	Exists(key string) bool
	Keys(pattern string) ([]string, error)
	Expire(key string, expiration time.Duration) error
	TTL(key string) (time.Duration, error)
	Clear() error
	Ping() error
}
