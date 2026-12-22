package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

// TempTokenInfo stores temporary token metadata | 临时Token信息
type TempTokenInfo struct {
	Token      string `json:"token"`
	LoginID    string `json:"loginId"`
	CreateTime int64  `json:"createTime"`
	ExpireTime int64  `json:"expireTime"`
	Used       bool   `json:"used,omitzero"`
	Extra      string `json:"extra,omitempty"`
}

// TempTokenManager manages short-lived one-time tokens | 临时Token管理器
type TempTokenManager struct {
	store *store.Store
}

// NewTempTokenManager creates a new temp token manager | 创建临时Token管理器
func NewTempTokenManager(storage adapter.Storage, prefix string) *TempTokenManager {
	return &TempTokenManager{
		store: store.New(storage, prefix),
	}
}

// CreateTempToken creates a new one-time temporary token | 创建一次性临时Token
func (m *TempTokenManager) CreateTempToken(ctx context.Context, loginID string, expireSeconds int64, extra string) (*TempTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	if expireSeconds <= 0 {
		expireSeconds = 300 // default 5 minutes
	}

	token := utils.RandomString(32)
	now := time.Now().Unix()

	info := &TempTokenInfo{
		Token:      token,
		LoginID:    loginID,
		CreateTime: now,
		ExpireTime: now + expireSeconds,
		Extra:      extra,
	}

	data, err := json.Marshal(info)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal temp token: %w", err)
	}

	ttl := time.Duration(expireSeconds) * time.Second
	if err := m.store.Set(ctx, layout.Temp(token), string(data), ttl); err != nil {
		return nil, fmt.Errorf("failed to store temp token: %w", err)
	}

	return info, nil
}

// GetTempTokenInfo retrieves temp token info without consuming | 获取临时Token信息（不消费）
func (m *TempTokenManager) GetTempTokenInfo(ctx context.Context, token string) (*TempTokenInfo, error) {
	raw, err := m.store.Get(ctx, layout.Temp(token))
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, errors.New("unexpected type for temp token data")
	}
	if err != nil {
		return nil, errs.ErrTempTokenNotFound
	}

	var info TempTokenInfo
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return nil, fmt.Errorf("failed to unmarshal temp token: %w", err)
	}

	return &info, nil
}

// VerifyTempToken verifies and consumes a one-time temp token | 验证并消费一次性临时Token
func (m *TempTokenManager) VerifyTempToken(ctx context.Context, token string) (*TempTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	info, err := m.GetTempTokenInfo(ctx, token)
	if err != nil {
		return nil, err
	}

	if info.Used {
		return nil, errs.ErrTempTokenUsed
	}

	if time.Now().Unix() > info.ExpireTime {
		return nil, errs.ErrTempTokenExpired
	}

	remaining := info.ExpireTime - time.Now().Unix()
	ttl := max(time.Duration(remaining)*time.Second, time.Second)
	// Claiming is atomic, so of several concurrent uses only one succeeds.
	// 占用是原子操作，并发使用只有一个成功。
	claimed, err := m.store.SetNX(ctx, layout.Temp(token)+":used", "1", ttl)
	if err != nil {
		return nil, err
	}
	if !claimed {
		return nil, errs.ErrTempTokenUsed
	}

	// Mark as used
	info.Used = true
	data, err := json.Marshal(info)
	if err != nil {
		return nil, err
	}

	// Unmarked, the token could be used again | 标记失败则令牌可被再次使用
	if err := m.store.Set(ctx, layout.Temp(token), string(data), ttl); err != nil {
		return nil, err
	}

	return info, nil
}

// DeleteTempToken deletes a temp token | 删除临时Token
func (m *TempTokenManager) DeleteTempToken(ctx context.Context, token string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.store.Delete(ctx, layout.Temp(token))
}
