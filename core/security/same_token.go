package security

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

const (
	// SameTokenHeader is the HTTP header name for same-token | 服务间调用令牌的 HTTP 头名
	SameTokenHeader = "SA-SAME-TOKEN"
)

// SameTokenTemplate manages service-to-service authentication tokens | 服务间调用令牌管理器
type SameTokenTemplate struct {
	store   *store.Store
	timeout time.Duration
}

// NewSameTokenTemplate creates a new same-token template | 创建服务间调用令牌管理器
func NewSameTokenTemplate(storage adapter.Storage, prefix string, timeout time.Duration) *SameTokenTemplate {
	if timeout <= 0 {
		timeout = 24 * time.Hour
	}
	return &SameTokenTemplate{
		store:   store.New(storage, prefix),
		timeout: timeout,
	}
}

// GetToken returns the current same-token, creating one if needed | 获取当前令牌（不存在则自动创建）
func (t *SameTokenTemplate) GetToken(ctx context.Context) (string, error) {
	current, err := t.store.Get(ctx, layout.SameToken())
	if err == nil && current != "" {
		return current, nil
	}
	// No token exists, create one
	return t.refreshToken(ctx)
}

// RefreshToken rotates the token: current → past, generate new | 刷新令牌（当前令牌变为旧令牌，生成新令牌）
func (t *SameTokenTemplate) RefreshToken(ctx context.Context) (string, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return "", cancelled
	}
	return t.refreshToken(ctx)
}

func (t *SameTokenTemplate) refreshToken(ctx context.Context) (string, error) {
	// The two writes of a rotation must both happen | 轮换的两次写入必须都完成
	ctx = context.WithoutCancel(ctx)

	// Archive current token as past
	// Rotating without archiving would cut off callers that hold the current token.
	// 不归档就轮换，会让持有当前令牌的调用方立即失效。
	current, err := t.getTokenFromStorage(ctx, layout.SameToken())
	if err != nil && !errors.Is(err, adapter.ErrNotFound) {
		return "", err
	}
	if current != "" {
		ttl, err := t.store.TTL(ctx, layout.SameToken())
		if err != nil || ttl <= 0 {
			ttl = t.timeout
		}
		if err := t.store.Set(ctx, layout.PastSameToken(), current, ttl); err != nil {
			return "", err
		}
	}

	// Generate new token
	newToken := utils.RandomString(64)
	if err := t.store.Set(ctx, layout.SameToken(), newToken, t.timeout); err != nil {
		return "", fmt.Errorf("failed to store same-token: %w", err)
	}
	return newToken, nil
}

// CheckToken validates a same-token value | 验证令牌
func (t *SameTokenTemplate) CheckToken(ctx context.Context, tokenValue string) error {
	if tokenValue == "" {
		return errs.ErrSameTokenInvalid
	}

	// Check current token
	current, _ := t.getTokenFromStorage(ctx, layout.SameToken())
	// Constant time, so that timing does not reveal a prefix of the token.
	// 常量时间比较，避免耗时暴露令牌前缀。
	if current != "" && subtle.ConstantTimeCompare([]byte(current), []byte(tokenValue)) == 1 {
		return nil
	}

	// Check past token (grace window)
	past, _ := t.getTokenFromStorage(ctx, layout.PastSameToken())
	if past != "" && subtle.ConstantTimeCompare([]byte(past), []byte(tokenValue)) == 1 {
		return nil
	}

	return errs.ErrSameTokenInvalid
}

// IsValid checks if a same-token is valid without returning error | 检查令牌是否有效
func (t *SameTokenTemplate) IsValid(ctx context.Context, tokenValue string) bool {
	return t.CheckToken(ctx, tokenValue) == nil
}

func (t *SameTokenTemplate) getTokenFromStorage(ctx context.Context, key string) (string, error) {
	return t.store.Get(ctx, key)
}
