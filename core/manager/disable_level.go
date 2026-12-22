package manager

import (
	"context"
	"time"

	"github.com/sa-tokens/sa-token-go/core/internal/disable"
	"github.com/sa-tokens/sa-token-go/core/store"
)

const (
	// DefaultDisableService default service dimension for tiered disable | 分级封禁默认 service
	DefaultDisableService = disable.DefaultService
)

// DisableLevel sets disable marker for loginID+service | 分级封禁
func (m *Manager) DisableLevel(ctx context.Context, loginID, service string, level int, duration time.Duration) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.disabled.SetLevel(ctx, loginID, service, level, duration)
}

// GetDisableLevel returns current level or NotDisableLevel | 获取封禁等级
func (m *Manager) GetDisableLevel(ctx context.Context, loginID, service string) int {
	return m.disabled.Level(ctx, loginID, service)
}

// IsDisableLevel reports whether current level >= threshold | 是否达到封禁等级
func (m *Manager) IsDisableLevel(ctx context.Context, loginID, service string, level int) bool {
	return m.disabled.Reaches(ctx, loginID, service, level)
}

// CheckDisableLevel returns error when disabled at threshold | 校验封禁等级
func (m *Manager) CheckDisableLevel(ctx context.Context, loginID, service string, level int) error {
	return m.disabled.CheckLevel(ctx, loginID, service, level)
}

// UntieDisableServices removes tiered disable keys | 解封指定 service
func (m *Manager) UntieDisableServices(ctx context.Context, loginID string, services ...string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.disabled.UntieServices(ctx, loginID, services...)
}
