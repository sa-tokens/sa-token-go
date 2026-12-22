package manager

import (
	"context"
	"time"

	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
)

// SafeKeyPrefix second-level auth storage namespace | 二级认证存储前缀
const SafeKeyPrefix = keys.SafeNS

// DefaultSafeService default service tag for safe-auth | 二级认证默认 service
const DefaultSafeService = "important"

func (m *Manager) safeDefaultService(service string) string {
	if service != "" {
		return service
	}
	if m.config != nil && m.config.SafeAuthDefaultService != "" {
		return m.config.SafeAuthDefaultService
	}
	return DefaultSafeService
}

// OpenSafe enables second-level authentication | 开启二级认证
func (m *Manager) OpenSafe(ctx context.Context, tokenValue, service string, safeTime int64) error {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if !m.IsLogin(ctx, tokenValue) {
		return ErrNotLogin
	}
	service = m.safeDefaultService(service)
	if safeTime <= 0 {
		return errs.ErrSafeTimeInvalid
	}
	if err := keys.CheckService(service); err != nil {
		return err
	}
	key := m.getSafeKey(tokenValue, service)
	return m.store.Set(ctx, key, "1", time.Duration(safeTime)*time.Second)
}

// IsSafe reports whether second-level auth is active | 是否已通过二级认证
func (m *Manager) IsSafe(ctx context.Context, tokenValue, service string) bool {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if tokenValue == "" {
		return false
	}
	service = m.safeDefaultService(service)
	if !m.IsLogin(ctx, tokenValue) {
		return false
	}
	ok, _ := m.store.Exists(ctx, m.getSafeKey(tokenValue, service))
	return ok
}

// CheckSafe asserts second-level auth | 校验二级认证
func (m *Manager) CheckSafe(ctx context.Context, tokenValue, service string) error {
	if !m.IsSafe(ctx, tokenValue, service) {
		return errs.ErrNotPassedSafeAuthWithService(m.safeDefaultService(service))
	}
	return nil
}

// GetSafeTime returns remaining TTL seconds, -2 if inactive | 二级认证剩余时间（秒）
func (m *Manager) GetSafeTime(ctx context.Context, tokenValue, service string) (int64, error) {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if tokenValue == "" {
		return -2, nil
	}
	service = m.safeDefaultService(service)
	return m.ttlSeconds(ctx, m.getSafeKey(tokenValue, service))
}

// CloseSafe removes second-level auth marker | 关闭二级认证
func (m *Manager) CloseSafe(ctx context.Context, tokenValue, service string) error {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if tokenValue == "" {
		return nil
	}
	service = m.safeDefaultService(service)
	return m.store.Delete(ctx, m.getSafeKey(tokenValue, service))
}

func (m *Manager) getSafeKey(tokenValue, service string) string {
	return layout.Safe(tokenValue, service)
}
