package manager

import "github.com/sa-tokens/sa-token-go/core/internal/disable"

// StpInterface is the permission / disable data source | 权限数据源接口
type StpInterface interface {
	GetPermissionList(loginID, loginType string) []string
	GetRoleList(loginID, loginType string) []string
	IsDisabled(loginID, service string) (level int, ttl int64)
}

// DefaultStpInterface is a no-op implementation | 默认实现
type DefaultStpInterface struct{}

// GetPermissionList returns nil to defer to session cache | 默认不从外部加载权限
func (d *DefaultStpInterface) GetPermissionList(loginID, loginType string) []string {
	return nil
}

// GetRoleList returns nil | 默认不从外部加载角色
func (d *DefaultStpInterface) GetRoleList(loginID, loginType string) []string {
	return nil
}

// IsDisabled reports not disabled | 默认未封禁
func (d *DefaultStpInterface) IsDisabled(loginID, service string) (level int, ttl int64) {
	return NotDisableLevel, NotValueExpire
}

const (
	// NotDisableLevel sentinel: not disabled | 未封禁
	NotDisableLevel = disable.NotLevel
	// MinDisableLevel minimum tiered disable level | 最小封禁等级
	MinDisableLevel = disable.MinLevel
	// NotValueExpire sentinel for missing TTL | 无 TTL / 未设置
	NotValueExpire = -2
)

// stpHolder lets an interface value be stored atomically.
// stpHolder 用于原子地存放接口值。
type stpHolder struct{ src StpInterface }

// SetStpInterface replaces the permission data source of this Manager; nil
// restores the default. It is safe to call concurrently with authorization.
// SetStpInterface 替换当前 Manager 的权限数据源，nil 表示恢复默认。可与鉴权并发调用。
func (m *Manager) SetStpInterface(src StpInterface) {
	if src == nil {
		src = &DefaultStpInterface{}
	}
	m.stp.Store(&stpHolder{src: src})
}

// StpInterface returns the permission data source of this Manager.
// StpInterface 返回当前 Manager 的权限数据源。
func (m *Manager) StpInterface() StpInterface {
	return m.stpSource()
}

func (m *Manager) stpSource() StpInterface {
	return m.stp.Load().src
}
