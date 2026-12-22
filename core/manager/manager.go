package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/auth"
	"github.com/sa-tokens/sa-token-go/core/internal/authz"
	"github.com/sa-tokens/sa-token-go/core/internal/disable"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
	"github.com/sa-tokens/sa-token-go/core/pool"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/token"
)

// Constants for storage keys and default values | 存储键和默认值常量
const (
	DefaultDevice     = auth.DefaultDevice
	DefaultPrefix     = "satoken:"
	DisableValue      = "1"
	DefaultRenewValue = "1"
	DefaultNonceTTL   = 5 * time.Minute

	// Key prefixes | 键前缀
	TokenKeyPrefix   = keys.TokenNS
	AccountKeyPrefix = keys.AccountNS
	DisableKeyPrefix = keys.DisableNS
	RenewKeyPrefix   = keys.RenewNS

	// Session keys | Session键
	SessionKeyLoginID     = "loginId"
	SessionKeyDevice      = "device"
	SessionKeyLoginTime   = "loginTime"
	SessionKeyPermissions = "permissions"
	SessionKeyRoles       = "roles"

	// Wildcard for permissions | 权限通配符
	PermissionWildcard  = authz.Wildcard
	PermissionSeparator = authz.Separator
)

// TokenState is the marker of a revoked token | 被撤销 Token 的状态标记
type TokenState = auth.TokenState

// Token states | Token 状态
const (
	TokenStateKickout  = auth.TokenStateKickout
	TokenStateReplaced = auth.TokenStateReplaced
)

// Error variables alias errs (same pointers as core re-exports) | 错误变量别名
var (
	// Deprecated: use errs.ErrAccountDisabled. | 请改用 errs.ErrAccountDisabled。
	ErrAccountDisabled = errs.ErrAccountDisabled
	// Deprecated: use errs.ErrNotLogin. | 请改用 errs.ErrNotLogin。
	ErrNotLogin = errs.ErrNotLogin
	// Deprecated: use errs.ErrTokenNotFound. | 请改用 errs.ErrTokenNotFound。
	ErrTokenNotFound = errs.ErrTokenNotFound
	// Deprecated: use errs.ErrInvalidTokenData. | 请改用 errs.ErrInvalidTokenData。
	ErrInvalidTokenData = errs.ErrInvalidTokenData
	// Deprecated: use errs.ErrMaxLoginCount. | 请改用 errs.ErrMaxLoginCount。
	ErrLoginLimitExceeded = errs.ErrMaxLoginCount
	// Deprecated: use errs.ErrKickedOut. | 请改用 errs.ErrKickedOut。
	ErrTokenKickout = errs.ErrKickedOut
	// Deprecated: use errs.ErrTokenReplaced. | 请改用 errs.ErrTokenReplaced。
	ErrTokenReplaced = errs.ErrTokenReplaced
)

// TokenInfo is the record stored for a token | Token 对应的存储记录
type TokenInfo = auth.TokenInfo

// Manager Authentication manager | 认证管理器
type Manager struct {
	storage        adapter.Storage
	store          *store.Store // Prefixing facade over storage | 带前缀的存储门面
	config         *config.Config
	generator      *token.Generator
	prefix         string
	nonceManager   *security.NonceManager
	refreshManager *security.RefreshTokenManager
	oauth2Server   *oauth2.OAuth2Server
	renewPool      *pool.RenewPoolManager
	eventManager   *listener.Manager
	apiKeyManager  *security.ApiKeyManager
	signTemplate   *security.SignTemplate
	tempTokenMgr   *security.TempTokenManager
	sameTokenTmpl  *security.SameTokenTemplate

	stp       atomic.Pointer[stpHolder] // Permission data source | 权限数据源
	logger    *slog.Logger
	closeOnce sync.Once

	auth     *auth.Service
	authz    *authz.Service
	disabled *disable.Service
}

// New builds a Manager and validates its configuration.
// New 创建 Manager 并校验配置。
func New(storage adapter.Storage, opts ...Option) (*Manager, error) {
	o := options{}
	for _, opt := range opts {
		opt(&o)
	}
	if storage == nil {
		return nil, fmt.Errorf("%w: storage is nil", errs.ErrInvalidConfig)
	}
	cfg := o.config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	// Work on a copy, so the caller's value is neither modified nor shared.
	// 使用副本：既不改动调用方的值，也不与之共享。
	cfg = cfg.Clone()
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", errs.ErrInvalidConfig, err)
	}
	return build(storage, cfg, o), nil
}

// NewManager creates a manager. When New would fail, the returned Manager is
// unusable: every storage operation reports the reason.
// NewManager 创建管理器。New 会失败时返回一个不可用的 Manager：所有存储操作都返回失败原因。
//
// Deprecated: use New, which reports the error.
// Deprecated: 请使用 New，它会返回错误。
func NewManager(storage adapter.Storage, cfg *config.Config) *Manager {
	m, err := New(storage, WithConfig(cfg))
	if err != nil {
		return build(unavailableStorage{err: err}, config.DefaultConfig(), options{})
	}
	return m
}

// build assembles a Manager from an already validated configuration.
// build 用已经校验过的配置组装 Manager。
func build(storage adapter.Storage, cfg *config.Config, o options) *Manager {
	logger := o.logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	events := listener.NewManager()
	events.SetPanicHandler(func(event listener.Event, _ *listener.EventData, recovered any) {
		logger.Error("sa-token: listener panic recovered", "event", event, "panic", recovered)
	})

	// Use configured prefix, fallback to default | 使用配置的前缀，回退到默认值
	prefix := cfg.KeyPrefix
	if prefix == "" {
		prefix = DefaultPrefix
	}

	// Initialize renew pool manager if configuration is provided | 如果配置了续期池，初始化续期池管理器
	var renewPoolManager *pool.RenewPoolManager
	if cfg.RenewPoolConfig != nil {
		var err error
		renewPoolManager, err = pool.NewRenewPoolManagerWithConfig(&pool.RenewPoolConfig{
			MinSize:             cfg.RenewPoolConfig.MinSize,             // Minimum pool size | 最小协程数
			MaxSize:             cfg.RenewPoolConfig.MaxSize,             // Maximum pool size | 最大协程数
			ScaleUpRate:         cfg.RenewPoolConfig.ScaleUpRate,         // Scale-up threshold | 扩容阈值
			ScaleDownRate:       cfg.RenewPoolConfig.ScaleDownRate,       // Scale-down threshold | 缩容阈值
			CheckInterval:       cfg.RenewPoolConfig.CheckInterval,       // Auto-scale check interval | 自动缩放检查间隔
			Expiry:              cfg.RenewPoolConfig.Expiry,              // Idle worker expiry duration | 空闲协程过期时间
			PrintStatusInterval: cfg.RenewPoolConfig.PrintStatusInterval, // Interval for periodic status printing | 定时打印池状态的间隔
			PreAlloc:            cfg.RenewPoolConfig.PreAlloc,            // Whether to pre-allocate memory | 是否预分配内存
			NonBlocking:         cfg.RenewPoolConfig.NonBlocking,         // Whether to use non-blocking mode | 是否为非阻塞模式
			Logger:              logger,                                  // Pool status output | 池状态输出
		})
		if err != nil {
			// Renewal falls back to plain goroutines | 续期退化为普通 goroutine
			logger.Error("sa-token: renew pool unavailable", "error", err)
		}
	}

	m := &Manager{
		storage:        storage,
		store:          store.New(storage, prefix),
		config:         cfg,
		generator:      token.NewGenerator(cfg),
		prefix:         prefix,
		nonceManager:   security.NewNonceManager(storage, prefix, DefaultNonceTTL),
		refreshManager: security.NewRefreshTokenManager(storage, prefix, TokenKeyPrefix, cfg),
		oauth2Server:   oauth2.NewOAuth2Server(storage, prefix),
		eventManager:   events,
		logger:         logger,
		renewPool:      renewPoolManager,
		apiKeyManager:  security.NewApiKeyManager(storage, prefix),
		signTemplate:   security.NewSignTemplate(storage, prefix, DefaultNonceTTL),
		tempTokenMgr:   security.NewTempTokenManager(storage, prefix),
		sameTokenTmpl:  security.NewSameTokenTemplate(storage, prefix, time.Duration(cfg.SameTokenTimeout)*time.Second),
	}
	m.SetStpInterface(o.stpInterface)
	m.wireServices()
	m.refreshManager.SetSessions(refreshSessions{m})
	m.auth.OnRevoke = m.refreshManager.RevokeByAccessToken
	// A banned account gets and keeps no OAuth2 token | 被封禁账号拿不到也保不住 OAuth2 令牌
	m.oauth2Server.SetAccountCheck(m.disabled.Check)
	return m
}

// Close stops the renewal pool and waits for asynchronous event listeners. It
// returns the error of ctx when the listeners do not finish in time, and may be
// called more than once.
// Close 停止续期池并等待异步事件监听器结束。监听器未在期限内结束时返回 ctx 的错误；可以多次调用。
func (m *Manager) Close(ctx context.Context) error {
	m.stopRenewPool()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.eventManager.Wait()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CloseManager stops the renewal pool without waiting for event listeners.
// CloseManager 停止续期池，不等待事件监听器。
func (m *Manager) CloseManager() {
	m.stopRenewPool()
}

func (m *Manager) stopRenewPool() {
	m.closeOnce.Do(func() {
		if m.renewPool != nil {
			m.renewPool.Stop()
		}
	})
}

// ============ Helper Methods | 辅助方法 ============

// ============ Login Authentication | 登录认证 ============

// Login Performs user login and returns token | 登录，返回Token
func (m *Manager) Login(ctx context.Context, loginID string, device ...string) (string, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return "", cancelled
	}
	return m.login(ctx, auth.LoginParams{
		LoginID:    loginID,
		Device:     auth.Device(device),
		TTL:        m.auth.Expiration(),
		RememberMe: false,
	})
}

// getRememberMeExpiration returns the remember-me token expiration | 返回记住我模式的Token过期时间
func (m *Manager) getRememberMeExpiration() time.Duration {
	if m.config.RememberMeTimeout > 0 {
		return time.Duration(m.config.RememberMeTimeout) * time.Second
	}
	return 0
}

// login signs in, first ending the refresh tokens of sessions that a login on a
// single-session account displaces, expired ones included.
// login 执行登录；不允许并发登录时，先终结将被顶掉的会话的刷新令牌（包括访问令牌已过期的）。
func (m *Manager) login(ctx context.Context, p auth.LoginParams) (string, error) {
	if !m.config.IsConcurrent {
		var err error
		if m.config.ReplacedRange == config.ReplacedAllDevices {
			err = m.refreshManager.RevokeAccount(ctx, p.LoginID)
		} else {
			err = m.refreshManager.RevokeDevice(ctx, p.LoginID, p.Device)
		}
		if err != nil {
			return "", err
		}
	}
	return m.auth.Login(ctx, p)
}

// LoginRememberMe performs login with remember-me mode (longer TTL) | 记住我模式登录（更长的Token有效期）
func (m *Manager) LoginRememberMe(ctx context.Context, loginID string, device ...string) (string, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return "", cancelled
	}
	return m.login(ctx, auth.LoginParams{
		LoginID:    loginID,
		Device:     auth.Device(device),
		TTL:        m.getRememberMeExpiration(),
		RememberMe: true,
	})
}

// IsRememberMeLogin checks if a token was created with remember-me mode | 检查Token是否为记住我模式创建
func (m *Manager) IsRememberMeLogin(ctx context.Context, tokenValue string) (bool, error) {
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return false, err
	}
	return info.IsRememberMe, nil
}

// LoginByToken Login with specified token (for seamless token refresh) | 使用指定Token登录（用于token无感刷新）
func (m *Manager) LoginByToken(ctx context.Context, loginID string, tokenValue string, device ...string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return err
	}
	// Otherwise any valid token could be passed off as another account's.
	// 否则任意有效 Token 都能冒充成其他账号的登录。
	if info.LoginID != loginID {
		return errs.ErrTokenLoginIDMismatch
	}
	return m.auth.Refresh(ctx, tokenValue)
}

// Logout Performs user logout | 登出
func (m *Manager) Logout(ctx context.Context, loginID string, device ...string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	deviceType := auth.Device(device)
	if err := keys.CheckDevice(deviceType); err != nil {
		return err
	}
	return m.revokeDevice(ctx, loginID, deviceType, listener.EventLogout)
}

// revokeDevice ends the refresh tokens of a device before its access tokens: a
// refresh running meanwhile then fails, or its new token is already listed.
// revokeDevice 先撤销设备的刷新令牌，再撤销访问令牌：并发的换发要么失败，要么新令牌已在列表中。
func (m *Manager) revokeDevice(ctx context.Context, loginID, device string, event listener.Event) error {
	// Also refresh tokens whose access token has expired | 访问令牌已过期的刷新令牌也要撤销
	refreshErr := m.refreshManager.RevokeDevice(ctx, loginID, device)
	return errors.Join(refreshErr, m.auth.RevokeDevice(ctx, loginID, device, event))
}

// LogoutByToken Logout by token | 根据Token登出
func (m *Manager) LogoutByToken(ctx context.Context, tokenValue string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.auth.Revoke(ctx, tokenValue, false, listener.EventLogout)
}

// Kickout Kick user offline (public method) | 踢人下线（公开方法）
func (m *Manager) Kickout(ctx context.Context, loginID string, device ...string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	deviceType := auth.Device(device)
	if err := keys.CheckDevice(deviceType); err != nil {
		return err
	}
	return m.revokeDevice(ctx, loginID, deviceType, listener.EventKickout)
}

// KickoutByToken Kick user offline (public method) | 根据Token踢人下线（公开方法）
func (m *Manager) KickoutByToken(ctx context.Context, tokenValue string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.auth.Revoke(ctx, tokenValue, false, listener.EventKickout)
}

// Replaced performs overrun logout for loginID+device (BE_REPLACED) | 顶号下线
func (m *Manager) Replaced(ctx context.Context, loginID string, device ...string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if strings.EqualFold(strings.TrimSpace(string(m.config.ReplacedRange)), string(config.ReplacedAllDevices)) {
		// Refresh tokens first, see revokeDevice | 先撤刷新令牌，见 revokeDevice
		failures := []error{m.refreshManager.RevokeAccount(ctx, loginID)}
		tokens, err := m.auth.Tokens(ctx, loginID)
		failures = append(failures, err)
		for _, tk := range tokens {
			failures = append(failures, m.auth.Revoke(ctx, tk, false, listener.EventReplaced))
		}
		return errors.Join(failures...)
	}
	deviceType := auth.Device(device)
	if err := keys.CheckDevice(deviceType); err != nil {
		return err
	}
	return m.revokeDevice(ctx, loginID, deviceType, listener.EventReplaced)
}

// ReplacedByToken marks a single token as replaced | 按 Token 顶号下线
func (m *Manager) ReplacedByToken(ctx context.Context, tokenValue string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.auth.Revoke(ctx, tokenValue, false, listener.EventReplaced)
}

// ============ Token Validation | Token验证 ============

// IsLogin 检查是否登录（传入值自动去前缀）
// IsLogin reports whether the token is signed in; a configured prefix is stripped first.
func (m *Manager) IsLogin(ctx context.Context, tokenValue string) bool {
	return m.auth.IsValid(ctx, tokenValue)
}

// CheckLogin Checks login status (throws error if not logged in) | 检查登录（未登录抛出错误）
func (m *Manager) CheckLogin(ctx context.Context, tokenValue string) error {
	if !m.IsLogin(ctx, tokenValue) {
		return ErrNotLogin
	}
	return nil
}

// CheckLoginWithState 检查是否登录（返回详细状态）
// 与 IsLogin 相同：先归一化 token，再查信息与续期，避免带前缀时续期写错键
func (m *Manager) CheckLoginWithState(ctx context.Context, tokenValue string) (bool, error) {
	return m.auth.Validate(ctx, tokenValue)
}

// GetLoginID Gets login ID from token | 根据Token获取登录ID
func (m *Manager) GetLoginID(ctx context.Context, tokenValue string) (string, error) {
	if !m.IsLogin(ctx, tokenValue) {
		return "", ErrNotLogin
	}
	return m.GetLoginIDNotCheck(ctx, tokenValue)
}

// GetLoginIDNotCheck Gets login ID without checking token validity | 获取登录ID（不检查Token是否有效）
func (m *Manager) GetLoginIDNotCheck(ctx context.Context, tokenValue string) (string, error) {
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return "", err
	}
	return info.LoginID, nil
}

// GetTokenValue Gets token by login ID | 根据登录ID获取Token
func (m *Manager) GetTokenValue(ctx context.Context, loginID string, device ...string) (string, error) {
	deviceType := auth.Device(device)
	if err := keys.CheckDevice(deviceType); err != nil {
		return "", err
	}
	accountKey := layout.Account(loginID, deviceType)

	tokenStr, err := m.store.Get(ctx, accountKey)
	if errors.Is(err, errs.ErrInvalidValueType) {
		return "", errs.ErrInvalidStorageValueType(m.prefix + accountKey)
	}
	if err != nil {
		return "", errs.ErrTokenNotFoundForLogin(loginID)
	}

	return tokenStr, nil
}

// GetTokenInfo Gets token information | 获取Token信息
func (m *Manager) GetTokenInfo(ctx context.Context, tokenValue string) (*TokenInfo, error) {
	info, err := m.auth.Info(ctx, tokenValue)
	if err != nil {
		return nil, err
	}
	if info.ActiveTime, err = m.auth.LastActive(ctx, tokenValue, info); err != nil {
		return nil, err
	}
	return info, nil
}

// ============ Account Disable | 账号封禁 ============

// Disable Disables an account | 封禁账号
func (m *Manager) Disable(ctx context.Context, loginID string, duration time.Duration) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if err := keys.CheckLoginID(loginID); err != nil {
		return err
	}
	// The ban goes first, so that no login slips in while sessions are being
	// revoked. IsLogin does not check bans, so a session that cannot be revoked
	// stays usable and the caller has to know.
	// 先写封禁，撤销会话期间就不会再有新登录插进来。IsLogin 不检查封禁，
	// 未能注销的会话仍可使用，必须让调用方知道。
	failures := []error{m.disabled.Ban(ctx, loginID, duration)}
	// Refresh tokens first, see revokeDevice | 先撤刷新令牌，见 revokeDevice
	failures = append(failures, m.refreshManager.RevokeAccount(ctx, loginID))
	tokens, listErr := m.auth.Tokens(ctx, loginID)
	failures = append(failures, listErr)
	for _, tokenValue := range tokens {
		failures = append(failures, m.auth.RevokeListed(ctx, loginID, "", tokenValue, true, listener.EventLogout))
	}
	failures = append(failures,
		m.oauth2Server.RevokeUserTokens(ctx, loginID))
	return errors.Join(failures...)
}

// Untie Re-enables a disabled account | 解封账号
func (m *Manager) Untie(ctx context.Context, loginID string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.disabled.Untie(ctx, loginID)
}

// IsDisable Checks if account is disabled | 检查账号是否被封禁
func (m *Manager) IsDisable(ctx context.Context, loginID string) bool {
	return m.disabled.IsDisabled(ctx, loginID)
}

// GetDisableTime Gets remaining disable time in seconds | 获取账号剩余封禁时间（秒）
func (m *Manager) GetDisableTime(ctx context.Context, loginID string) (int64, error) {
	return m.ttlSeconds(ctx, m.disabled.Key(loginID))
}

// ============ Session Management | Session管理 ============

// GetSession Gets session by login ID | 获取Session
func (m *Manager) GetSession(ctx context.Context, loginID string) (*session.Session, error) {
	sess, err := session.Load(ctx, loginID, m.storage, m.prefix)
	// Only a missing session is replaced: an empty one saved after a failed read
	// would wipe the stored permissions and roles.
	// 只有不存在时才新建：读取失败后保存的空会话会抹掉原有的权限和角色。
	if errors.Is(err, session.ErrSessionNotFound) {
		return session.NewSession(loginID, m.storage, m.prefix), nil
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// GetSessionByToken Gets session by token | 根据Token获取Session
func (m *Manager) GetSessionByToken(ctx context.Context, tokenValue string) (*session.Session, error) {
	loginID, err := m.GetLoginID(ctx, tokenValue)
	if err != nil {
		return nil, err
	}
	return m.GetSession(ctx, loginID)
}

// DeleteSession Deletes session | 删除Session
func (m *Manager) DeleteSession(ctx context.Context, loginID string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	sess, err := m.GetSession(ctx, loginID)
	if err != nil {
		return err
	}
	return sess.Destroy(ctx)
}

// ============ Permission Validation | 权限验证 ============

// SetPermissions Sets permissions for user | 设置权限
func (m *Manager) SetPermissions(ctx context.Context, loginID string, permissions []string) error {
	return m.authz.SetPermissions(ctx, loginID, permissions)
}

// GetPermissions Gets permission list | 获取权限列表
func (m *Manager) GetPermissions(ctx context.Context, loginID string) ([]string, error) {
	return m.authz.Permissions(ctx, loginID)
}

// HasPermission reports whether loginID holds permission | 检查是否有指定权限
func (m *Manager) HasPermission(ctx context.Context, loginID string, permission string) bool {
	return m.authz.HasPermission(ctx, loginID, permission)
}

// HasPermissionsAnd reports whether loginID holds every permission | 检查是否拥有所有权限（AND）
func (m *Manager) HasPermissionsAnd(ctx context.Context, loginID string, permissions []string) bool {
	for _, perm := range permissions {
		if !m.HasPermission(ctx, loginID, perm) {
			return false
		}
	}
	return true
}

// HasPermissionsOr reports whether loginID holds any of the permissions | 检查是否拥有任一权限（OR）
func (m *Manager) HasPermissionsOr(ctx context.Context, loginID string, permissions []string) bool {
	for _, perm := range permissions {
		if m.HasPermission(ctx, loginID, perm) {
			return true
		}
	}
	return false
}

// ============ Role Validation | 角色验证 ============

// SetRoles Sets roles for user | 设置角色
func (m *Manager) SetRoles(ctx context.Context, loginID string, roles []string) error {
	return m.authz.SetRoles(ctx, loginID, roles)
}

// GetRoles Gets role list | 获取角色列表
func (m *Manager) GetRoles(ctx context.Context, loginID string) ([]string, error) {
	return m.authz.Roles(ctx, loginID)
}

// HasRole reports whether loginID holds role | 检查是否有指定角色
func (m *Manager) HasRole(ctx context.Context, loginID string, role string) bool {
	return m.authz.HasRole(ctx, loginID, role)
}

// HasRolesAnd reports whether loginID holds every role | 检查是否拥有所有角色（AND）
func (m *Manager) HasRolesAnd(ctx context.Context, loginID string, roles []string) bool {
	for _, role := range roles {
		if !m.HasRole(ctx, loginID, role) {
			return false
		}
	}
	return true
}

// HasRolesOr reports whether loginID holds any of the roles | 检查是否拥有任一角色（OR）
func (m *Manager) HasRolesOr(ctx context.Context, loginID string, roles []string) bool {
	for _, role := range roles {
		if m.HasRole(ctx, loginID, role) {
			return true
		}
	}
	return false
}

// ============ Token Tags | Token标签 ============

// SetTokenTag Sets token tag | 设置Token标签
func (m *Manager) SetTokenTag(tokenValue, tag string) error {
	// Token tag API not implemented; use Session for custom metadata.
	return errs.ErrFeatureNotSupportedNamed("token-tag")
}

// GetTokenTag Gets token tag | 获取Token标签
func (m *Manager) GetTokenTag(tokenValue string) (string, error) {
	// Token tag API not implemented.
	return "", errs.ErrFeatureNotSupportedNamed("token-tag")
}

// ============ Session Query | 会话查询 ============

// GetTokenValueListByLoginID Gets all tokens for specified account | 获取指定账号的所有Token
func (m *Manager) GetTokenValueListByLoginID(ctx context.Context, loginID string) ([]string, error) {
	return m.auth.Tokens(ctx, loginID)
}

// GetSessionCountByLoginID Gets session count for specified account | 获取指定账号的Session数量
func (m *Manager) GetSessionCountByLoginID(ctx context.Context, loginID string) (int, error) {
	tokens, err := m.GetTokenValueListByLoginID(ctx, loginID)
	if err != nil {
		return 0, err
	}
	return len(tokens), nil
}

// ============ Internal Helper Methods | 内部辅助方法 ============

// layout builds keys without a prefix; the store adds it.
// layout 生成不带前缀的键，前缀由 store 添加。
var layout keys.Builder

// ttlSeconds returns the remaining seconds of key: -1 for no expiration, and -2
// with the error when the key is missing or the storage fails.
// ttlSeconds 返回键的剩余秒数：永不过期为 -1；键不存在或存储故障时返回 -2 和错误。
func (m *Manager) ttlSeconds(ctx context.Context, key string) (int64, error) {
	ttl, err := m.store.TTL(ctx, key)
	if err != nil {
		return -2, err
	}
	if ttl == store.NoExpiry {
		return -1, nil
	}
	return int64(ttl.Seconds()), nil
}

// getTokenKey Gets token storage key | 获取Token存储键
func (m *Manager) getTokenKey(tokenValue string) string {
	return layout.Token(tokenValue)
}

// ============ Event Management | 事件管理 ============

// RegisterFunc registers a function as an event listener | 注册函数作为事件监听器
func (m *Manager) RegisterFunc(event listener.Event, fn func(*listener.EventData)) {
	if m.eventManager != nil {
		m.eventManager.RegisterFunc(event, fn)
	}
}

// Register registers an event listener | 注册事件监听器
func (m *Manager) Register(event listener.Event, listener listener.Listener) string {
	if m.eventManager != nil {
		return m.eventManager.Register(event, listener)
	}
	return ""
}

// RegisterWithConfig registers an event listener with config | 注册带配置的事件监听器
func (m *Manager) RegisterWithConfig(event listener.Event, listener listener.Listener, config listener.ListenerConfig) string {
	if m.eventManager != nil {
		return m.eventManager.RegisterWithConfig(event, listener, config)
	}
	return ""
}

// Unregister removes an event listener by ID | 根据ID移除事件监听器
func (m *Manager) Unregister(id string) bool {
	if m.eventManager != nil {
		return m.eventManager.Unregister(id)
	}
	return false
}

// TriggerEvent manually triggers an event | 手动触发事件
func (m *Manager) TriggerEvent(data *listener.EventData) {
	if m.eventManager != nil {
		m.eventManager.Trigger(data)
	}
}

// WaitEvents waits for all async event listeners to complete | 等待所有异步事件监听器完成
func (m *Manager) WaitEvents() {
	if m.eventManager != nil {
		m.eventManager.Wait()
	}
}

// GetEventManager gets the event manager | 获取事件管理器
func (m *Manager) GetEventManager() *listener.Manager {
	return m.eventManager
}

// ============ Public Getters | 公共获取器 ============

// GetConfig Gets configuration | 获取配置
func (m *Manager) GetConfig() *config.Config {
	return m.config
}

// GetStorage Gets storage | 获取存储
func (m *Manager) GetStorage() adapter.Storage {
	return m.storage
}

// ============ Security Features | 安全特性 ============

// GenerateNonce Generates a one-time nonce | 生成一次性随机数
func (m *Manager) GenerateNonce(ctx context.Context) (string, error) {
	return m.nonceManager.Generate(ctx)
}

// VerifyNonce Verifies a nonce | 验证随机数
func (m *Manager) VerifyNonce(ctx context.Context, nonce string) bool {
	return m.nonceManager.Verify(ctx, nonce)
}

// LoginWithRefreshToken Logs in with refresh token | 使用刷新令牌登录
func (m *Manager) LoginWithRefreshToken(ctx context.Context, loginID, device string) (*security.RefreshTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	deviceType := auth.Device([]string{device})

	sessions := refreshSessions{m}
	accessToken, err := sessions.Issue(ctx, loginID, deviceType)
	if err != nil {
		return nil, err
	}
	pair, err := m.refreshManager.GenerateTokenPair(ctx, loginID, deviceType, accessToken)
	if err != nil {
		// Nobody would hold the token | 否则这个访问令牌无人持有
		return nil, errors.Join(err, sessions.Revoke(ctx, accessToken))
	}
	// A sign-out between the two steps had no refresh token to revoke yet.
	// 两步之间发生的登出，当时还没有可撤销的刷新令牌。
	if _, err := m.auth.Info(ctx, accessToken); err != nil {
		return nil, errors.Join(err, m.refreshManager.RevokeRefreshToken(ctx, pair.RefreshToken))
	}
	return pair, nil
}

// RefreshAccessToken Refreshes access token | 刷新访问令牌
func (m *Manager) RefreshAccessToken(ctx context.Context, refreshToken string) (*security.RefreshTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	return m.refreshManager.RefreshAccessToken(ctx, refreshToken)
}

// RevokeRefreshToken revokes a refresh token and its access token
// RevokeRefreshToken 撤销刷新令牌及其访问令牌
func (m *Manager) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return m.refreshManager.RevokeRefreshToken(ctx, refreshToken)
}

// GetOAuth2Server Gets OAuth2 server instance | 获取OAuth2服务器实例
func (m *Manager) GetOAuth2Server() *oauth2.OAuth2Server {
	return m.oauth2Server
}

// ============ API Key | API Key 管理 ============

// CreateApiKey creates a new API key | 创建 API Key
func (m *Manager) CreateApiKey(ctx context.Context, loginID, title string, expireSeconds int64, extra string) (*security.ApiKeyInfo, error) {
	return m.apiKeyManager.CreateApiKey(ctx, loginID, title, expireSeconds, extra)
}

// GetApiKeyInfo retrieves API key info | 获取 API Key 信息
func (m *Manager) GetApiKeyInfo(ctx context.Context, key string) (*security.ApiKeyInfo, error) {
	return m.apiKeyManager.GetApiKeyInfo(ctx, key)
}

// VerifyApiKey verifies an API key | 验证 API Key
func (m *Manager) VerifyApiKey(ctx context.Context, key string) (*security.ApiKeyInfo, error) {
	return m.apiKeyManager.VerifyApiKey(ctx, key)
}

// DeleteApiKey deletes an API key | 删除 API Key
func (m *Manager) DeleteApiKey(ctx context.Context, key string) error {
	return m.apiKeyManager.DeleteApiKey(ctx, key)
}

// DisableApiKey disables an API key | 禁用 API Key
func (m *Manager) DisableApiKey(ctx context.Context, key string) error {
	return m.apiKeyManager.DisableApiKey(ctx, key)
}

// EnableApiKey re-enables a disabled API key | 启用 API Key
func (m *Manager) EnableApiKey(ctx context.Context, key string) error {
	return m.apiKeyManager.EnableApiKey(ctx, key)
}

// ============ Signature | 参数签名 ============

// Sign generates HMAC-SHA256 signature | 生成签名
func (m *Manager) Sign(params map[string]string, secret string) string {
	return m.signTemplate.Sign(params, secret)
}

// VerifySign verifies signature with replay protection | 验证签名（含防重放）
func (m *Manager) VerifySign(ctx context.Context, params map[string]string, secret, timestamp, nonce, signature string, maxAgeSeconds int64) error {
	return m.signTemplate.VerifySign(ctx, params, secret, timestamp, nonce, signature, maxAgeSeconds)
}

// ============ Temp Token | 临时Token ============

// CreateTempToken creates a one-time temporary token | 创建一次性临时Token
func (m *Manager) CreateTempToken(ctx context.Context, loginID string, expireSeconds int64, extra string) (*security.TempTokenInfo, error) {
	return m.tempTokenMgr.CreateTempToken(ctx, loginID, expireSeconds, extra)
}

// VerifyTempToken verifies and consumes a temp token | 验证并消费临时Token
func (m *Manager) VerifyTempToken(ctx context.Context, token string) (*security.TempTokenInfo, error) {
	return m.tempTokenMgr.VerifyTempToken(ctx, token)
}

// GetTempTokenInfo retrieves temp token info | 获取临时Token信息
func (m *Manager) GetTempTokenInfo(ctx context.Context, token string) (*security.TempTokenInfo, error) {
	return m.tempTokenMgr.GetTempTokenInfo(ctx, token)
}

// DeleteTempToken deletes a temp token | 删除临时Token
func (m *Manager) DeleteTempToken(ctx context.Context, token string) error {
	return m.tempTokenMgr.DeleteTempToken(ctx, token)
}

// ============ Same-Token | 服务间调用令牌 ============

// GetSameToken returns the current same-token, creating one if needed | 获取服务间调用令牌（不存在则自动创建）
func (m *Manager) GetSameToken(ctx context.Context) (string, error) {
	return m.sameTokenTmpl.GetToken(ctx)
}

// RefreshSameToken rotates the same-token | 刷新服务间调用令牌
func (m *Manager) RefreshSameToken(ctx context.Context) (string, error) {
	return m.sameTokenTmpl.RefreshToken(ctx)
}

// CheckSameToken validates a same-token value | 验证服务间调用令牌
func (m *Manager) CheckSameToken(ctx context.Context, tokenValue string) error {
	return m.sameTokenTmpl.CheckToken(ctx, tokenValue)
}

// IsSameTokenValid checks if a same-token is valid | 检查服务间调用令牌是否有效
func (m *Manager) IsSameTokenValid(ctx context.Context, tokenValue string) bool {
	return m.sameTokenTmpl.IsValid(ctx, tokenValue)
}
