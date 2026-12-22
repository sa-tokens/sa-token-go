package stputil

import (
	"sync/atomic"

	"github.com/sa-tokens/sa-token-go/core/manager"
)

// StpInterface is an alias to manager.StpInterface | 权限数据源接口（与 manager 一致）
type StpInterface = manager.StpInterface

// DefaultStpInterface is an alias to manager.DefaultStpInterface | 默认实现
type DefaultStpInterface = manager.DefaultStpInterface

// pendingStpInterface remembers the source set through this package, so that it
// also applies to a Manager installed later.
// pendingStpInterface 记住经由本包设置的数据源，使其对之后安装的 Manager 同样生效。
var pendingStpInterface atomic.Pointer[StpInterface]

// SetStpInterface sets the permission data source of the global Manager, now and
// after later SetManager calls. nil restores the default.
// SetStpInterface 设置全局 Manager 的权限数据源，之后 SetManager 安装的实例同样生效。
// nil 表示恢复默认。
func SetStpInterface(impl StpInterface) {
	if impl == nil {
		impl = &DefaultStpInterface{}
	}
	pendingStpInterface.Store(&impl)
	if mgr := GetManager(); mgr != nil {
		mgr.SetStpInterface(impl)
	}
}

// GetStpInterface returns the permission data source in effect | 返回当前生效的权限数据源
func GetStpInterface() StpInterface {
	if mgr := GetManager(); mgr != nil {
		return mgr.StpInterface()
	}
	if p := pendingStpInterface.Load(); p != nil {
		return *p
	}
	return &DefaultStpInterface{}
}
