// Package memory is an in-process storage driver.
// memory 包是进程内存储驱动。
package memory

import (
	"context"
	"errors"
	"iter"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
)

var (
	// ErrKeyNotFound 键不存在错误
	ErrKeyNotFound = adapter.ErrNotFound
	// ErrKeyExpired 键已过期错误
	ErrKeyExpired error = expiredError{}
)

// expiredError keeps its own identity and text while also matching
// adapter.ErrNotFound, because an expired key is a missing key.
// expiredError 保留自己的身份与错误文本，同时匹配 adapter.ErrNotFound：过期的键就是不存在的键。
type expiredError struct{}

func (expiredError) Error() string { return "key expired" }

func (expiredError) Is(target error) bool { return target == adapter.ErrNotFound }

var (
	_ adapter.Storage  = (*Storage)(nil)
	_ adapter.SetStore = (*Storage)(nil)
)

// item 存储项
type item struct {
	value      string
	members    map[string]struct{} // Non-nil for a set | 集合类型时非 nil
	expiration int64               // 过期时刻，Unix 纳秒（0 表示永不过期）
}

// isExpired 检查是否过期（使用传入的时间戳避免重复调用）
func (i item) isExpired(now int64) bool {
	return i.expiration > 0 && now >= i.expiration
}

// expireAt turns a ttl into an absolute Unix time in nanoseconds; ttl <= 0 means never.
// expireAt 把 ttl 换算为 Unix 纳秒时间戳；ttl <= 0 表示永不过期。
func expireAt(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	return time.Now().Add(ttl).UnixNano()
}

// Storage 内存存储实现
type Storage struct {
	data       map[string]item
	mu         sync.RWMutex
	cancelFunc context.CancelFunc // 用于停止清理协程
	closed     bool
}

// NewStorage 创建内存存储
func NewStorage() *Storage {
	return NewStorageWithCleanupInterval(time.Minute)
}

// NewStorageWithCleanupInterval 创建内存存储
func NewStorageWithCleanupInterval(interval time.Duration) *Storage {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Storage{
		data:       make(map[string]item),
		cancelFunc: cancel,
	}
	// 启动清理协程
	go s.cleanup(ctx, interval)
	return s
}

// lookup returns the live item at key. The caller holds the lock. Expired items
// are left for the cleanup goroutine: deleting them later, outside the lock,
// could remove a value written in the meantime.
// lookup 返回 key 处未过期的条目，调用方需持有锁。过期条目留给清理协程处理：
// 在锁外延迟删除可能删掉期间新写入的值。
func (s *Storage) lookup(key string) (item, error) {
	it, ok := s.data[key]
	switch {
	case !ok:
		return item{}, ErrKeyNotFound
	case it.isExpired(time.Now().UnixNano()):
		return item{}, ErrKeyExpired
	}
	return it, nil
}

// load is lookup under the read lock | 在读锁下执行 lookup
func (s *Storage) load(key string) (item, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lookup(key)
}

// Get 获取值
func (s *Storage) Get(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	it, err := s.load(key)
	if err == nil && it.members != nil {
		return "", errs.ErrInvalidValueType
	}
	return it.value, err
}

// Set 设置键值对
func (s *Storage) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = item{value: value, expiration: expireAt(ttl)}
	return nil
}

// SetNX 仅当键不存在时写入
func (s *Storage) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.lookup(key); err == nil {
		return false, nil
	}
	s.data[key] = item{value: value, expiration: expireAt(ttl)}
	return true, nil
}

// SetKeepTTL 设置键值但保持原有TTL不变
func (s *Storage) SetKeepTTL(ctx context.Context, key, value string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	it, err := s.lookup(key)
	if err != nil {
		return err
	}
	it.value, it.members = value, nil
	s.data[key] = it
	return nil
}

// GetDel 原子地读取并删除键
func (s *Storage) GetDel(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	it, err := s.lookup(key)
	if err != nil {
		return "", err
	}
	if it.members != nil {
		return "", errs.ErrInvalidValueType
	}
	delete(s.data, key)
	return it.value, nil
}

// Delete 删除键
func (s *Storage) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		delete(s.data, key)
	}
	return nil
}

// Exists 检查键是否存在
func (s *Storage) Exists(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, err := s.load(key)
	return err == nil, nil
}

// Expire 设置键的过期时间
func (s *Storage) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	it, err := s.lookup(key)
	if err != nil {
		return err
	}
	it.expiration = expireAt(ttl)
	s.data[key] = it
	return nil
}

// TTL 获取键的剩余生存时间
func (s *Storage) TTL(ctx context.Context, key string) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	it, err := s.load(key)
	if err != nil {
		return 0, err
	}
	if it.expiration == 0 {
		return adapter.NoExpiry, nil
	}
	// Rounded up to a whole second, like the Redis TTL command, so a live key
	// never reports zero.
	// 向上取整到秒（与 Redis 的 TTL 命令一致），存活的键不会报告 0。
	remaining := time.Duration(max(it.expiration-time.Now().UnixNano(), 0))
	return (remaining + time.Second - 1).Truncate(time.Second), nil
}

// SAdd 向集合添加成员，有效期只增不减
func (s *Storage) SAdd(ctx context.Context, key, member string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	it, err := s.lookup(key)
	switch {
	case err != nil: // New or expired set | 新建或已过期的集合
		it = item{members: map[string]struct{}{}, expiration: expireAt(ttl)}
	case it.members == nil:
		return errs.ErrInvalidValueType
	case it.expiration != 0:
		if next := expireAt(ttl); next == 0 || next > it.expiration {
			it.expiration = next
		}
	}
	it.members[member] = struct{}{}
	s.data[key] = it
	return nil
}

// SRem 删除集合成员，集合为空时删除键
func (s *Storage) SRem(ctx context.Context, key string, members ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	it, err := s.lookup(key)
	if err != nil {
		return nil
	}
	if it.members == nil {
		return errs.ErrInvalidValueType
	}
	for _, member := range members {
		delete(it.members, member)
	}
	if len(it.members) == 0 {
		delete(s.data, key)
	}
	return nil
}

// SMembers 返回集合成员的快照
func (s *Storage) SMembers(ctx context.Context, key string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	it, err := s.lookup(key)
	if err != nil {
		return nil, nil
	}
	if it.members == nil {
		return nil, errs.ErrInvalidValueType
	}
	return slices.Collect(maps.Keys(it.members)), nil
}

// Scan yields a snapshot of the matching keys, so the loop body may write.
// Scan 产出匹配键的快照，因此循环体内可以写入。
func (s *Storage) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		if err := ctx.Err(); err != nil {
			yield("", err)
			return
		}
		for _, key := range s.matching(pattern) {
			if !yield(key, nil) {
				return
			}
		}
	}
}

// matching 返回匹配模式且未过期的键
func (s *Storage) matching(pattern string) []string {
	now := time.Now().UnixNano()

	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := make([]string, 0, 16) // 预分配容量
	for key, it := range s.data {
		if !it.isExpired(now) && matchPattern(key, pattern) {
			keys = append(keys, key)
		}
	}
	return keys
}

// Reset removes every key. It is meant for tests.
// Reset 删除所有键，供测试使用。
func (s *Storage) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.data)
}

// Ping 检查存储可用性
func (s *Storage) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return errors.New("storage is closed")
	}
	return nil
}

// Close 关闭存储，停止清理协程
func (s *Storage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	s.closed = true
	if s.cancelFunc != nil {
		s.cancelFunc()
	}
	return nil
}

// cleanup 定期清理过期数据
func (s *Storage) cleanup(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.removeExpiredItems()
		}
	}
}

// removeExpiredItems 批量删除过期项
func (s *Storage) removeExpiredItems() {
	now := time.Now().UnixNano()

	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.data, func(_ string, it item) bool { return it.isExpired(now) })
}

// matchPattern 简单的模式匹配
func matchPattern(key, pattern string) bool {
	// 空模式或通配符匹配所有
	if pattern == "" || pattern == "*" {
		return true
	}

	// 移除前缀 **/（支持 Redis 风格）
	pattern = strings.TrimPrefix(pattern, "**/")

	// 没有通配符，精确匹配
	if !strings.Contains(pattern, "*") {
		return key == pattern
	}

	// 前缀匹配：prefix*
	if strings.HasSuffix(pattern, "*") && strings.Count(pattern, "*") == 1 {
		return strings.HasPrefix(key, pattern[:len(pattern)-1])
	}

	// 后缀匹配：*suffix
	if strings.HasPrefix(pattern, "*") && strings.Count(pattern, "*") == 1 {
		return strings.HasSuffix(key, pattern[1:])
	}

	// 包含匹配：prefix*suffix
	if strings.Count(pattern, "*") == 1 {
		parts := strings.SplitN(pattern, "*", 2)
		return strings.HasPrefix(key, parts[0]) && strings.HasSuffix(key, parts[1])
	}

	// 复杂模式：递归匹配
	return simpleWildcardMatch(key, pattern)
}

// simpleWildcardMatch 简单通配符匹配
func simpleWildcardMatch(s, pattern string) bool {
	if pattern == "" {
		return s == ""
	}
	if pattern == "*" {
		return true
	}

	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}

	// 检查第一部分
	if parts[0] != "" && !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]

	// 检查最后一部分
	if parts[len(parts)-1] != "" {
		if !strings.HasSuffix(s, parts[len(parts)-1]) {
			return false
		}
		s = s[:len(s)-len(parts[len(parts)-1])]
	}

	// 检查中间部分
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		idx := strings.Index(s, parts[i])
		if idx == -1 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}

	return true
}
