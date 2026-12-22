package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

// layout builds keys without a prefix; the store adds it.
// layout 生成不带前缀的键，前缀由 store 添加。
var layout keys.Builder

// ApiKeyInfo stores API key metadata | API Key 信息
type ApiKeyInfo struct {
	Key        string `json:"key"`
	LoginID    string `json:"loginId"`
	Title      string `json:"title,omitempty"`
	CreateTime int64  `json:"createTime"`
	ExpireTime int64  `json:"expireTime,omitzero"` // 0 means never expire
	Disabled   bool   `json:"disabled,omitzero"`
	Extra      string `json:"extra,omitempty"`
}

// ApiKeyManager manages API keys | API Key 管理器
type ApiKeyManager struct {
	store *store.Store
}

// NewApiKeyManager creates a new API key manager | 创建 API Key 管理器
func NewApiKeyManager(storage adapter.Storage, prefix string) *ApiKeyManager {
	return &ApiKeyManager{
		store: store.New(storage, prefix),
	}
}

// CreateApiKey creates a new API key | 创建 API Key
func (m *ApiKeyManager) CreateApiKey(ctx context.Context, loginID, title string, expireSeconds int64, extra string) (*ApiKeyInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	key := utils.RandomString(32)
	now := time.Now().Unix()

	info := &ApiKeyInfo{
		Key:        key,
		LoginID:    loginID,
		Title:      title,
		CreateTime: now,
		Extra:      extra,
	}

	if expireSeconds > 0 {
		info.ExpireTime = now + expireSeconds
	}

	data, err := json.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal api key info: %w", err)
	}

	ttl := time.Duration(0)
	if expireSeconds > 0 {
		ttl = time.Duration(expireSeconds) * time.Second
	}

	if err := m.store.Set(ctx, layout.APIKey(key), string(data), ttl); err != nil {
		return nil, fmt.Errorf("failed to store api key: %w", err)
	}

	return info, nil
}

// GetApiKeyInfo retrieves API key info | 获取 API Key 信息
func (m *ApiKeyManager) GetApiKeyInfo(ctx context.Context, key string) (*ApiKeyInfo, error) {
	raw, err := m.store.Get(ctx, layout.APIKey(key))
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, errors.New("unexpected type for api key data")
	}
	if err != nil {
		return nil, errs.ErrApiKeyNotFound
	}

	var info ApiKeyInfo
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal api key info: %w", err)
	}

	return &info, nil
}

// VerifyApiKey verifies an API key and returns its info | 验证 API Key 并返回信息
func (m *ApiKeyManager) VerifyApiKey(ctx context.Context, key string) (*ApiKeyInfo, error) {
	info, err := m.GetApiKeyInfo(ctx, key)
	if err != nil {
		return nil, err
	}

	if info.Disabled {
		return nil, errs.ErrApiKeyDisabled
	}

	if info.ExpireTime > 0 && time.Now().Unix() > info.ExpireTime {
		return nil, errs.ErrApiKeyExpired
	}

	return info, nil
}

// DeleteApiKey deletes an API key | 删除 API Key
func (m *ApiKeyManager) DeleteApiKey(ctx context.Context, key string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.store.Delete(ctx, layout.APIKey(key))
}

// DisableApiKey disables an API key | 禁用 API Key
func (m *ApiKeyManager) DisableApiKey(ctx context.Context, key string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	info, err := m.GetApiKeyInfo(ctx, key)
	if err != nil {
		return err
	}
	info.Disabled = true

	data, err := json.Marshal(info)
	if err != nil {
		return err
	}

	ttl := time.Duration(0)
	if info.ExpireTime > 0 {
		remaining := info.ExpireTime - time.Now().Unix()
		if remaining > 0 {
			ttl = time.Duration(remaining) * time.Second
		}
	}

	return m.store.Set(ctx, layout.APIKey(key), string(data), ttl)
}

// EnableApiKey re-enables a disabled API key | 启用 API Key
func (m *ApiKeyManager) EnableApiKey(ctx context.Context, key string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	info, err := m.GetApiKeyInfo(ctx, key)
	if err != nil {
		return err
	}
	info.Disabled = false

	data, err := json.Marshal(info)
	if err != nil {
		return err
	}

	ttl := time.Duration(0)
	if info.ExpireTime > 0 {
		remaining := info.ExpireTime - time.Now().Unix()
		if remaining > 0 {
			ttl = time.Duration(remaining) * time.Second
		}
	}

	return m.store.Set(ctx, layout.APIKey(key), string(data), ttl)
}
