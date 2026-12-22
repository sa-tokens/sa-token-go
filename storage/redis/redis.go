package redis

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// Storage Redis存储实现
type Storage struct {
	client    *redis.Client
	opTimeout time.Duration
}

// Config Redis配置
type Config struct {
	Host     string
	Port     int
	Password string
	Database int
	PoolSize int
	// Optional timeouts for redis client
	DialTimeout  time.Duration
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	PoolTimeout  time.Duration
	// OperationTimeout applies to each single storage operation context
	OperationTimeout time.Duration
}

// NewStorage 通过Redis URL创建存储
func NewStorage(url string) (*Storage, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("failed to parse redis url: %w", err)
	}

	client := redis.NewClient(opts)

	// 测试连接
	ctx := context.Background()
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to redis: %w", err)
	}

	return &Storage{
		client:    client,
		opTimeout: 3 * time.Second,
	}, nil
}

// NewStorageFromConfig 通过配置创建存储
func NewStorageFromConfig(cfg *Config) (*Storage, error) {
	client := redis.NewClient(&redis.Options{
		Addr:         fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Password:     cfg.Password,
		DB:           cfg.Database,
		PoolSize:     cfg.PoolSize,
		DialTimeout:  cfg.DialTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
		PoolTimeout:  cfg.PoolTimeout,
	})

	// 测试连接
	ctx := context.Background()
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("failed to connect to redis: %w", err)
	}

	opTimeout := cfg.OperationTimeout
	if opTimeout <= 0 {
		opTimeout = 3 * time.Second
	}

	return &Storage{
		client:    client,
		opTimeout: opTimeout,
	}, nil
}

// NewStorageFromClient 从已有的Redis客户端创建存储
func NewStorageFromClient(client *redis.Client) *Storage {
	return &Storage{
		client:    client,
		opTimeout: 3 * time.Second,
	}
}

var (
	_ adapter.Storage  = (*Storage)(nil)
	_ adapter.SetStore = (*Storage)(nil)
)

// addMember adds a member and only ever lengthens the lifetime of the set, in
// one step so that concurrent logins cannot shorten it.
// addMember 添加成员且只延长集合有效期；用一段脚本完成，避免并发登录把有效期改短。
var addMember = redis.NewScript(`
local existed = redis.call('exists', KEYS[1])
redis.call('sadd', KEYS[1], ARGV[1])
local ttl = tonumber(ARGV[2])
if ttl <= 0 then
	redis.call('persist', KEYS[1])
elseif existed == 0 then
	redis.call('pexpire', KEYS[1], ttl)
else
	local current = redis.call('pttl', KEYS[1])
	if current >= 0 and current < ttl then
		redis.call('pexpire', KEYS[1], ttl)
	end
end
return 1
`)

// Get 获取值
func (s *Storage) Get(ctx context.Context, key string) (string, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	val, err := s.client.Get(ctx, key).Result()
	return val, notFound(err)
}

// Set 设置键值对；ttl <= 0 表示永不过期
func (s *Storage) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	// go-redis reads -1 as KEEPTTL, so clamp | go-redis 把 -1 当作 KEEPTTL，需要归零
	return s.client.Set(ctx, key, value, max(ttl, 0)).Err()
}

// SetNX 仅当键不存在时写入
func (s *Storage) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	err := s.client.SetArgs(ctx, key, value, redis.SetArgs{Mode: "NX", TTL: max(ttl, 0)}).Err()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	return err == nil, err
}

// SetKeepTTL 设置键值但保持原有TTL不变；SET XX KEEPTTL 在一条命令内完成
func (s *Storage) SetKeepTTL(ctx context.Context, key, value string) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return notFound(s.client.SetArgs(ctx, key, value, redis.SetArgs{Mode: "XX", KeepTTL: true}).Err())
}

// GetDel 原子地读取并删除键（需要 Redis 6.2 及以上）
func (s *Storage) GetDel(ctx context.Context, key string) (string, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	val, err := s.client.GetDel(ctx, key).Result()
	return val, notFound(err)
}

// Delete 删除键
func (s *Storage) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return ctx.Err()
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.client.Del(ctx, keys...).Err()
}

// Exists 检查键是否存在
func (s *Storage) Exists(ctx context.Context, key string) (bool, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	n, err := s.client.Exists(ctx, key).Result()
	return n > 0, err
}

// Expire 设置键的过期时间；ttl <= 0 改为永不过期
func (s *Storage) Expire(ctx context.Context, key string, ttl time.Duration) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()

	var (
		changed bool
		err     error
	)
	if ttl > 0 {
		changed, err = s.client.Expire(ctx, key, ttl).Result()
	} else {
		changed, err = s.client.Persist(ctx, key).Result()
	}
	if err != nil || changed {
		return err
	}
	// PERSIST also answers false for a key that has no TTL.
	// 键本来就没有 TTL 时 PERSIST 同样返回 false。
	n, err := s.client.Exists(ctx, key).Result()
	if err != nil {
		return err
	}
	if n == 0 {
		return adapter.ErrNotFound
	}
	return nil
}

// TTL 获取键的剩余生存时间
func (s *Storage) TTL(ctx context.Context, key string) (time.Duration, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	ttl, err := s.client.TTL(ctx, key).Result()
	switch {
	case err != nil:
		return 0, err
	case ttl == -2:
		return 0, adapter.ErrNotFound
	case ttl == -1:
		return adapter.NoExpiry, nil
	}
	return ttl, nil
}

// SAdd 向集合添加成员，有效期只增不减
func (s *Storage) SAdd(ctx context.Context, key, member string, ttl time.Duration) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return addMember.Run(ctx, s.client, []string{key}, member, max(ttl, 0).Milliseconds()).Err()
}

// SRem 删除集合成员
func (s *Storage) SRem(ctx context.Context, key string, members ...string) error {
	if len(members) == 0 {
		return ctx.Err()
	}
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	values := make([]any, len(members))
	for i, member := range members {
		values[i] = member
	}
	return s.client.SRem(ctx, key, values...).Err()
}

// SMembers 返回集合的全部成员
func (s *Storage) SMembers(ctx context.Context, key string) ([]string, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.client.SMembers(ctx, key).Result()
}

// Scan yields the matching keys batch by batch; each batch has its own timeout.
// Scan 分批产出匹配的键，每批单独计时。
func (s *Storage) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		var cursor uint64
		for {
			keys, next, err := s.scanBatch(ctx, cursor, pattern)
			if err != nil {
				yield("", err)
				return
			}
			for _, key := range keys {
				if !yield(key, nil) {
					return
				}
			}
			if cursor = next; cursor == 0 {
				return
			}
		}
	}
}

func (s *Storage) scanBatch(ctx context.Context, cursor uint64, pattern string) ([]string, uint64, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.client.Scan(ctx, cursor, pattern, 1000).Result()
}

// Ping 检查连接
func (s *Storage) Ping(ctx context.Context) error {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	return s.client.Ping(ctx).Err()
}

// Close 关闭连接
func (s *Storage) Close() error {
	return s.client.Close()
}

// GetClient 获取Redis客户端（用于高级操作）
func (s *Storage) GetClient() *redis.Client {
	return s.client
}

// notFound turns the Redis "nil reply" into adapter.ErrNotFound. The key is left
// out of the message because keys embed tokens.
// notFound 把 Redis 的空应答转为 adapter.ErrNotFound。错误信息不带键名：键中带有 Token。
func notFound(err error) error {
	if errors.Is(err, redis.Nil) {
		return adapter.ErrNotFound
	}
	return err
}

// withTimeout bounds ctx with the configured per-operation timeout.
// withTimeout 为 ctx 加上单次操作超时。
func (s *Storage) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.opTimeout > 0 {
		return context.WithTimeout(ctx, s.opTimeout)
	}
	return context.WithCancel(ctx)
}

// Builder Redis存储构建器
type Builder struct {
	host     string
	port     int
	password string
	database int
	poolSize int
}

// NewBuilder 创建构建器
func NewBuilder() *Builder {
	return &Builder{
		host:     "localhost",
		port:     6379,
		password: "",
		database: 0,
		poolSize: 10,
	}
}

// Host 设置主机
func (b *Builder) Host(host string) *Builder {
	b.host = host
	return b
}

// Port 设置端口
func (b *Builder) Port(port int) *Builder {
	b.port = port
	return b
}

// Password 设置密码
func (b *Builder) Password(password string) *Builder {
	b.password = password
	return b
}

// Database 设置数据库
func (b *Builder) Database(database int) *Builder {
	b.database = database
	return b
}

// PoolSize 设置连接池大小
func (b *Builder) PoolSize(poolSize int) *Builder {
	b.poolSize = poolSize
	return b
}

// Build 构建存储
func (b *Builder) Build() (*Storage, error) {
	return NewStorageFromConfig(&Config{
		Host:     b.host,
		Port:     b.port,
		Password: b.password,
		Database: b.database,
		PoolSize: b.poolSize,
	})
}
