package manager

import (
	"context"
	"time"

	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// UpdateLastActiveToNow refreshes TokenInfo.ActiveTime | 更新最后活跃时间
func (m *Manager) UpdateLastActiveToNow(ctx context.Context, tokenValue string) error {
	// A completed request still counts as activity | 请求结束后活跃时间仍应记录
	return m.auth.Touch(context.WithoutCancel(ctx), tokenValue)
}

// GetTokenLastActiveTime returns TokenInfo.ActiveTime | 最后活跃时间戳
func (m *Manager) GetTokenLastActiveTime(ctx context.Context, tokenValue string) (int64, error) {
	info, err := m.auth.Record(ctx, tokenValue)
	if err != nil {
		return 0, err
	}
	return m.auth.LastActive(ctx, tokenValue, info)
}

// CheckActiveTimeout returns active-timeout error when idle too long | 校验活跃超时
func (m *Manager) CheckActiveTimeout(ctx context.Context, tokenValue string) error {
	if m.config.ActiveTimeout <= 0 {
		return nil
	}
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return err
	}
	// An unreadable activity time refuses the request | 读不到活跃时间时拒绝请求
	active, err := m.auth.LastActive(ctx, tokenValue, info)
	if err != nil {
		return err
	}
	if time.Now().Unix()-active > m.config.ActiveTimeout {
		return errs.ErrActiveTimeoutWithToken(tokenValue)
	}
	return nil
}

// GetTokenTimeout returns remaining TTL seconds for token mapping (-1 no limit / key missing semantics) | Token 剩余 TTL
func (m *Manager) GetTokenTimeout(ctx context.Context, tokenValue string) (int64, error) {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if tokenValue == "" {
		return -2, nil
	}
	return m.ttlSeconds(ctx, m.getTokenKey(tokenValue))
}

// GetSessionTimeout returns TTL for Account-Session | 账号 Session TTL
func (m *Manager) GetSessionTimeout(ctx context.Context, loginID string) (int64, error) {
	return m.ttlSeconds(ctx, layout.Of(session.AccountSessionKeyPrefix, loginID))
}

// GetTokenSessionTimeout returns the remaining TTL of the Token-Session | 返回 Token-Session 的剩余有效期
func (m *Manager) GetTokenSessionTimeout(ctx context.Context, tokenValue string) (int64, error) {
	tokenValue = m.CutTokenPrefix(tokenValue)
	return m.ttlSeconds(ctx, layout.Of(session.TokenSessionKeyPrefix, tokenValue))
}

// RenewTimeout renews token + account + account-session TTL | 续期
func (m *Manager) RenewTimeout(ctx context.Context, tokenValue string, seconds int64) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if tokenValue == "" || seconds <= 0 {
		return nil
	}
	return m.auth.Extend(ctx, tokenValue, time.Duration(seconds)*time.Second)
}
