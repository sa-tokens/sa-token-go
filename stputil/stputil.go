// Package stputil is the package-level facade of sa-token: the functions act on a
// default Manager installed with SetManager, and Register and Type keep one per
// account system. Without a Manager every call returns errs.ErrNotInitialized,
// or the zero value when it returns no error.
//
// Package stputil 是 sa-token 的包级门面：函数作用于 SetManager 安装的默认 Manager，
// Register 与 Type 按账号体系分别保存实例。没有 Manager 时，调用返回
// errs.ErrNotInitialized；不返回 error 的调用返回零值。
package stputil

//go:generate go run ./internal/genfacade

import (
	"context"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"

	core "github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/core/session"
)

// Security type aliases | 安全模块类型别名
type (
	ApiKeyInfo        = security.ApiKeyInfo
	TempTokenInfo     = security.TempTokenInfo
	SameTokenTemplate = security.SameTokenTemplate
)

// Context keys of the token helpers | Token 辅助函数使用的 context 键
var (
	TokenValueKey  = "stplogic:tokenvalue"
	LoginIdKey     = "stplogic:loginid"
	PermissionsKey = "stplogic:permissions"
	RolesKey       = "stplogic:roles"
)

// LoginID is the set of types accepted as a login identifier.
// LoginID 是可以作为登录标识的类型集合。
type LoginID interface {
	~string | ~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}

// idString formats a login id by its underlying kind, so that a String method on
// a named type cannot change the identity.
// idString 按底层类型格式化登录标识，避免命名类型的 String 方法改变身份。
func idString[T LoginID](id T) string {
	v := reflect.ValueOf(id)
	switch {
	case v.CanInt():
		return strconv.FormatInt(v.Int(), 10)
	case v.CanUint():
		return strconv.FormatUint(v.Uint(), 10)
	default:
		return v.String()
	}
}

// ============ Instances | 实例 ============

// StpLogic calls one Manager. It is safe for concurrent use.
// StpLogic 调用某一个 Manager，可并发使用。
type StpLogic struct {
	manager atomic.Pointer[manager.Manager]
	// ctx is set only on handles returned by WithContext and never changes.
	// ctx 只在 WithContext 返回的句柄上设置，之后不再改变。
	ctx context.Context
}

var (
	global   atomic.Pointer[StpLogic]
	registry sync.Map // login type -> *StpLogic | 账号体系 -> *StpLogic
)

// NewStpLogic returns a handle on mgr | 返回 mgr 的句柄
func NewStpLogic(mgr *manager.Manager) *StpLogic {
	s := &StpLogic{}
	s.manager.Store(mgr)
	return s
}

// current returns the default handle; without one, a handle without a Manager.
// current 返回默认句柄；未安装时返回一个没有 Manager 的句柄。
func current() *StpLogic {
	if s := global.Load(); s != nil {
		return s
	}
	return &StpLogic{}
}

// SetManager installs the default Manager | 安装默认 Manager
func SetManager(mgr *manager.Manager) {
	if src := pendingStpInterface.Load(); src != nil && mgr != nil {
		mgr.SetStpInterface(*src)
	}
	if !global.CompareAndSwap(nil, NewStpLogic(mgr)) {
		current().SetManager(mgr)
	}
}

// GetManager returns the default Manager, or nil | 返回默认 Manager，未安装时为 nil
func GetManager() *manager.Manager {
	return current().GetManager()
}

// CloseManager closes the default Manager and removes it | 关闭默认 Manager 并移除
func CloseManager() {
	if s := global.Load(); s != nil {
		s.CloseManager()
		s.SetManager(nil)
	}
}

// SetStpLogic replaces the default handle | 替换默认句柄
func SetStpLogic(logic *StpLogic) {
	global.Store(logic)
}

// GetStpLogic returns the default handle, or nil | 返回默认句柄，未安装时为 nil
func GetStpLogic() *StpLogic {
	return global.Load()
}

// Register installs mgr for the account system loginType; a nil mgr removes it.
// Register 为账号体系 loginType 安装 mgr；mgr 为 nil 时移除。
func Register(loginType string, mgr *manager.Manager) {
	if mgr == nil {
		registry.Delete(loginType)
		return
	}
	registry.Store(loginType, NewStpLogic(mgr))
}

// Type returns the handle registered for loginType. For an unknown type every
// call fails with errs.ErrNotInitialized.
// Type 返回 loginType 注册的句柄。未注册的类型，所有调用都以 errs.ErrNotInitialized 失败。
func Type(loginType string) *StpLogic {
	if v, ok := registry.Load(loginType); ok {
		if s, ok := v.(*StpLogic); ok {
			return s
		}
	}
	return &StpLogic{}
}

// WithContext returns a handle on the default Manager whose calls carry ctx to
// the storage. The package functions use context.Background.
// WithContext 返回默认 Manager 的句柄，经由它发起的调用会把 ctx 带到存储层。
// 包级函数使用 context.Background。
func WithContext(ctx context.Context) *StpLogic {
	return current().WithContext(ctx)
}

// WithContext returns a handle on the same Manager that carries ctx | 返回携带 ctx 的同一 Manager 句柄
func (s *StpLogic) WithContext(ctx context.Context) *StpLogic {
	handle := NewStpLogic(s.current())
	handle.ctx = ctx
	return handle
}

func (s *StpLogic) current() *manager.Manager {
	if s == nil {
		return nil
	}
	return s.manager.Load()
}

// context returns the bound context, or Background when none was bound.
// context 返回绑定的 context，未绑定时返回 Background。
func (s *StpLogic) context() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

// GetManager returns the Manager of the handle, or nil | 返回句柄的 Manager，没有则为 nil
func (s *StpLogic) GetManager() *manager.Manager {
	return s.current()
}

// SetManager replaces the Manager of the handle | 替换句柄的 Manager
func (s *StpLogic) SetManager(mgr *manager.Manager) {
	s.manager.Store(mgr)
}

// CloseManager releases the resources of the Manager | 释放 Manager 的资源
func (s *StpLogic) CloseManager() {
	if m := s.current(); m != nil {
		m.CloseManager()
	}
}

// ============ Request context | 请求上下文 ============

type ctxKeyLogin struct{}

// NewContext records the authenticated login id in ctx. The framework
// middlewares call it after a request passed their checks.
// An empty loginID leaves ctx unchanged, so an anonymous pass through an inner
// middleware keeps the identity an outer one recorded.
// NewContext 把已认证的登录标识写入 ctx。框架中间件在请求通过校验后调用它。
// loginID 为空时 ctx 原样返回，内层中间件的匿名放行不会抹掉外层记录的身份。
func NewContext(ctx context.Context, loginID string) context.Context {
	if loginID == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyLogin{}, loginID)
}

// FromContext returns the login id of the request: a switched identity first,
// then the authenticated one.
// FromContext 返回当前请求的登录标识：优先取临时切换的身份，其次取已认证的身份。
func FromContext(ctx context.Context) (string, bool) {
	if id := GetSwitchLoginID(ctx); id != "" {
		return id, true
	}
	id, ok := ctx.Value(ctxKeyLogin{}).(string)
	return id, ok && id != ""
}

// SetTokenValueToCtx stores the token in ctx under TokenValueKey | 以 TokenValueKey 把 Token 写入 ctx
func SetTokenValueToCtx(parent context.Context, token string) context.Context {
	return context.WithValue(parent, TokenValueKey, token)
}

// GetTokenValueFromCtx reads the token stored under TokenValueKey | 读取以 TokenValueKey 写入的 Token
func GetTokenValueFromCtx(ctx context.Context) string {
	s, _ := ctx.Value(TokenValueKey).(string)
	return s
}

// GetLoginIDFromCtx returns the switched identity, or the owner of the token in ctx.
// GetLoginIDFromCtx 返回切换后的身份，否则返回 ctx 中 Token 的归属账号。
func GetLoginIDFromCtx(ctx context.Context) (string, error) {
	if id := GetSwitchLoginID(ctx); id != "" {
		return id, nil
	}
	tv := GetTokenValueFromCtx(ctx)
	if tv == "" {
		return "", core.ErrNotLogin
	}
	return WithContext(ctx).GetLoginID(tv)
}

// GetTokenInfoFromCtx returns the record of the token in ctx | 返回 ctx 中 Token 的记录
func GetTokenInfoFromCtx(ctx context.Context) (*manager.TokenInfo, error) {
	tv := GetTokenValueFromCtx(ctx)
	if tv == "" {
		return nil, core.ErrNotLogin
	}
	return WithContext(ctx).GetTokenInfo(tv)
}

// ============ Calls that do more than delegate | 不只是转发的调用 ============

// CheckDisable fails when the owner of the token is banned | Token 归属账号被封禁时返回错误
func (s *StpLogic) CheckDisable(tokenValue string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if s.IsDisable(loginID) {
		return core.NewAccountDisabledError(loginID)
	}
	return nil
}

// CheckPermission requires the token to hold permission | 要求 Token 拥有指定权限
func (s *StpLogic) CheckPermission(tokenValue string, permission string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasPermission(loginID, permission) {
		return core.NewPermissionDeniedError(permission)
	}
	return nil
}

// CheckPermissionAnd requires every permission | 要求拥有全部权限
func (s *StpLogic) CheckPermissionAnd(tokenValue string, permissions []string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasPermissionsAnd(loginID, permissions) {
		return core.NewPermissionDeniedListError(permissions)
	}
	return nil
}

// CheckPermissionOr requires any of the permissions | 要求拥有任一权限
func (s *StpLogic) CheckPermissionOr(tokenValue string, permissions []string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasPermissionsOr(loginID, permissions) {
		return core.NewPermissionDeniedListError(permissions)
	}
	return nil
}

// GetPermissionList returns the permissions of the token owner | 返回 Token 归属账号的权限
func (s *StpLogic) GetPermissionList(tokenValue string) ([]string, error) {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return nil, err
	}
	return s.GetPermissions(loginID)
}

// CheckRole requires the token to hold role | 要求 Token 拥有指定角色
func (s *StpLogic) CheckRole(tokenValue string, role string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasRole(loginID, role) {
		return core.NewRoleDeniedError(role)
	}
	return nil
}

// CheckRoleAnd requires every role | 要求拥有全部角色
func (s *StpLogic) CheckRoleAnd(tokenValue string, roles []string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasRolesAnd(loginID, roles) {
		return core.NewRoleDeniedListError(roles)
	}
	return nil
}

// CheckRoleOr requires any of the roles | 要求拥有任一角色
func (s *StpLogic) CheckRoleOr(tokenValue string, roles []string) error {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return err
	}
	if !s.HasRolesOr(loginID, roles) {
		return core.NewRoleDeniedListError(roles)
	}
	return nil
}

// GetRoleList returns the roles of the token owner | 返回 Token 归属账号的角色
func (s *StpLogic) GetRoleList(tokenValue string) ([]string, error) {
	loginID, err := s.GetLoginID(tokenValue)
	if err != nil {
		return nil, err
	}
	return s.GetRoles(loginID)
}

// GetTokenSession loads the existing Token-Session | 读取已有的 Token-Session
func (s *StpLogic) GetTokenSession(tokenValue string) (*session.Session, error) {
	m := s.current()
	if m == nil {
		return nil, errs.ErrNotInitialized
	}
	return m.GetTokenSession(s.context(), tokenValue, false)
}

// GetTokenSessionOrCreate loads or creates the Token-Session | 读取或创建 Token-Session
func (s *StpLogic) GetTokenSessionOrCreate(tokenValue string) (*session.Session, error) {
	m := s.current()
	if m == nil {
		return nil, errs.ErrNotInitialized
	}
	return m.GetTokenSession(s.context(), tokenValue, true)
}

// GetAnonTokenSession returns the Token-Session of an anonymous caller, using the
// context of the request.
// GetAnonTokenSession 返回匿名调用方的 Token-Session，使用请求的 context。
func (s *StpLogic) GetAnonTokenSession(currentToken string, rc adapter.RequestContext) (*session.Session, error) {
	m := s.current()
	if m == nil {
		return nil, errs.ErrNotInitialized
	}
	return m.GetAnonTokenSession(rc.Context(), currentToken, rc)
}

// LoginWithRefreshToken signs in and issues a refresh token | 登录并签发刷新令牌
func (s *StpLogic) LoginWithRefreshToken(loginID string, device ...string) (*security.RefreshTokenInfo, error) {
	m := s.current()
	if m == nil {
		return nil, errs.ErrNotInitialized
	}
	deviceType := manager.DefaultDevice
	if len(device) > 0 {
		deviceType = device[0]
	}
	return m.LoginWithRefreshToken(s.context(), loginID, deviceType)
}
