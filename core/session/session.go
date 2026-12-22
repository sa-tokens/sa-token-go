package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// layout builds keys without a prefix; the store adds it.
// layout 生成不带前缀的键，前缀由 store 添加。
var layout keys.Builder

// Error variables (session cannot import root core: import cycle via core/satoken → manager → session)
// 错误变量（session 不能导入根 core：core/satoken → manager → session 会循环依赖）
var (
	ErrSessionNotFound    = errs.ErrSessionNotFound
	ErrInvalidSessionData = errs.ErrInvalidSessionData
)

// Session stores user data for Account-Session, Token-Session, or Custom-Session | 会话对象
type Session struct {
	ID         string         `json:"id"`
	Type       string         `json:"type,omitempty"`
	LoginType  string         `json:"loginType,omitempty"`
	LoginID    string         `json:"loginId,omitempty"`
	Token      string         `json:"token,omitempty"`
	CreateTime int64          `json:"createTime"`
	Data       map[string]any `json:"data"`
	mu         sync.RWMutex   `json:"-"`
	store      *store.Store   `json:"-"` // adds the key prefix | 负责添加键前缀
	keyPrefix  string         `json:"-"` // not persisted; derived on load | 存储前缀（不落库，加载时推导）
}

// NewSession creates an Account-Session keyed by loginId | 创建账号会话
func NewSession(id string, storage adapter.Storage, prefix string) *Session {
	return &Session{
		ID:         id,
		Type:       TypeAccount,
		LoginID:    id,
		CreateTime: time.Now().Unix(),
		Data:       make(map[string]any),
		store:      store.New(storage, prefix),
		keyPrefix:  AccountSessionKeyPrefix,
	}
}

// NewTokenSession creates a Token-Session keyed by token value | 创建 Token 会话
func NewTokenSession(tokenValue string, storage adapter.Storage, prefix, loginType string) *Session {
	if loginType == "" {
		loginType = "login"
	}
	return &Session{
		ID:         tokenValue,
		Type:       TypeToken,
		LoginType:  loginType,
		Token:      tokenValue,
		CreateTime: time.Now().Unix(),
		Data:       make(map[string]any),
		store:      store.New(storage, prefix),
		keyPrefix:  TokenSessionKeyPrefix,
	}
}

// NewAnonTokenSession creates an anonymous Token-Session | 创建匿名 Token 会话
func NewAnonTokenSession(tokenValue string, storage adapter.Storage, prefix, loginType string) *Session {
	if loginType == "" {
		loginType = "login"
	}
	return &Session{
		ID:         tokenValue,
		Type:       TypeAnon,
		LoginType:  loginType,
		Token:      tokenValue,
		CreateTime: time.Now().Unix(),
		Data:       make(map[string]any),
		store:      store.New(storage, prefix),
		keyPrefix:  TokenSessionKeyPrefix,
	}
}

func (s *Session) normalizeMeta() {
	if s.keyPrefix == "" {
		s.keyPrefix = AccountSessionKeyPrefix
	}
	if s.Type == "" {
		if s.keyPrefix == TokenSessionKeyPrefix {
			s.Type = TypeToken
		} else if s.keyPrefix == CustomSessionKeyPrefix {
			s.Type = TypeCustom
		} else {
			s.Type = TypeAccount
		}
	}
}

// Persist saves the session with optional TTL | 持久化会话
func (s *Session) Persist(ctx context.Context, ttl time.Duration) error {
	if ttl > 0 {
		return s.saveWithTTL(ctx, ttl)
	}
	return s.save(ctx)
}

// ============ Data Operations | 数据操作 ============

// Set Sets value | 设置值
func (s *Session) Set(ctx context.Context, key string, value any, ttl ...time.Duration) error {
	if key == "" {
		return errors.New("key cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.Data[key] = value
	return s.write(ctx, ttl)
}

// SetMulti sets multiple key-value pairs | 设置多个键值对
func (s *Session) SetMulti(ctx context.Context, values map[string]any, ttl ...time.Duration) error {
	if len(values) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for key, value := range values {
		if key == "" {
			return errors.New("key cannot be empty")
		}
		s.Data[key] = value
	}

	return s.write(ctx, ttl)
}

// Get Gets value | 获取值
func (s *Session) Get(key string) (any, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	value, exists := s.Data[key]
	return value, exists
}

// GetString gets string value | 获取字符串值
func (s *Session) GetString(key string) string {
	if value, exists := s.Get(key); exists {
		if str, ok := value.(string); ok {
			return str
		}
	}
	return ""
}

// GetInt gets integer value | 获取整数值
func (s *Session) GetInt(key string) int {
	if value, exists := s.Get(key); exists {
		switch v := value.(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		}
	}
	return 0
}

// GetInt64 获取int64值
func (s *Session) GetInt64(key string) int64 {
	if value, exists := s.Get(key); exists {
		switch v := value.(type) {
		case int64:
			return v
		case int:
			return int64(v)
		case float64:
			return int64(v)
		}
	}
	return 0
}

// GetBool 获取布尔值
func (s *Session) GetBool(key string) bool {
	if value, exists := s.Get(key); exists {
		if b, ok := value.(bool); ok {
			return b
		}
	}
	return false
}

// Has 检查键是否存在
func (s *Session) Has(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.Data[key]
	return exists
}

// Delete 删除键
func (s *Session) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.Data, key)
	return s.write(ctx, nil)
}

// Clear Clears all data | 清空所有数据
func (s *Session) Clear(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.Data = make(map[string]any)
	return s.write(ctx, nil)
}

// Keys Gets all keys | 获取所有键
func (s *Session) Keys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	keys := make([]string, 0, len(s.Data))
	for key := range s.Data {
		keys = append(keys, key)
	}
	return keys
}

// Size Gets data count | 获取数据数量
func (s *Session) Size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.Data)
}

// IsEmpty Checks if session has no data | 检查Session是否为空
func (s *Session) IsEmpty() bool {
	return s.Size() == 0
}

// Renew extends the session TTL without modifying content | 续期 Session 的 TTL，但不修改内容
func (s *Session) Renew(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		return nil // 不允许设置 0 TTL，避免误删
	}

	key := s.getStorageKey()
	return s.store.Expire(ctx, key, ttl)
}

// ============ Internal Methods | 内部方法 ============

// write saves a change. An explicit ttl is applied, zero or less meaning no
// expiry; without one the stored lifetime is kept.
// write 保存修改。显式给出 ttl 时按其设置（小于等于 0 表示永不过期）；未给出时保留原有效期。
func (s *Session) write(ctx context.Context, ttl []time.Duration) error {
	if len(ttl) > 0 {
		return s.saveWithTTL(ctx, max(ttl[0], 0))
	}
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSessionData, err)
	}
	err = s.store.SetKeepTTL(ctx, s.getStorageKey(), string(data))
	// Not stored yet | 尚未保存过
	if errors.Is(err, adapter.ErrNotFound) {
		return s.save(ctx)
	}
	return err
}

// save Saves session to storage | 保存到存储
func (s *Session) save(ctx context.Context) error {
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSessionData, err)
	}

	key := s.getStorageKey()
	return s.store.Set(ctx, key, string(data), 0)
}

// saveWithTTL saves session with TTL | 带 TTL 保存 Session
func (s *Session) saveWithTTL(ctx context.Context, ttl time.Duration) error {
	data, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSessionData, err)
	}

	key := s.getStorageKey()
	return s.store.Set(ctx, key, string(data), ttl)
}

// getStorageKey Gets storage key for this session | 获取Session的存储键
func (s *Session) getStorageKey() string {
	s.normalizeMeta()
	return layout.Of(s.keyPrefix, s.ID)
}

// ============ Static Methods | 静态方法 ============

// Load Loads session from storage | 从存储加载
func Load(ctx context.Context, id string, storage adapter.Storage, prefix string) (*Session, error) {
	return LoadWithKeyPrefix(ctx, id, storage, prefix, AccountSessionKeyPrefix)
}

// LoadWithKeyPrefix loads a session using an explicit storage namespace | 按前缀加载会话
func LoadWithKeyPrefix(ctx context.Context, id string, storage adapter.Storage, prefix, keyPrefix string) (*Session, error) {
	if id == "" {
		return nil, errors.New("session id cannot be empty")
	}
	if keyPrefix == "" {
		keyPrefix = AccountSessionKeyPrefix
	}

	st := store.New(storage, prefix)
	raw, err := st.Get(ctx, layout.Of(keyPrefix, id))
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, ErrInvalidSessionData
	}
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, ErrSessionNotFound
	}
	// An outage is not a missing session: callers must not overwrite it.
	// 存储故障不等于会话不存在：调用方不得覆盖它。
	if err != nil {
		return nil, err
	}

	var session Session
	if err := json.Unmarshal([]byte(raw), &session); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSessionData, err)
	}

	session.store = st
	session.keyPrefix = keyPrefix
	session.normalizeMeta()
	return &session, nil
}

// Destroy Destroys session | 销毁Session
func (s *Session) Destroy(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := s.getStorageKey()
	return s.store.Delete(ctx, key)
}
