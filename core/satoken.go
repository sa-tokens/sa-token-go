package core

import (
	stdcontext "context"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/builder"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/context"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
	"github.com/sa-tokens/sa-token-go/core/router"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/token"
	"github.com/sa-tokens/sa-token-go/core/utils"
	"github.com/sa-tokens/sa-token-go/core/version"
)

// Version Sa-Token-Go version | Sa-Token-Go版本
const Version = version.Version

// AuthHeaderName 标准 Authorization 头名（与 context.AuthHeaderName 一致，供业务层常量引用）
// AuthHeaderName is the standard Authorization header name
const AuthHeaderName = context.AuthHeaderName

// ============ Exported Types | 导出的类型 ============
// Export main types and functions for external use | 导出主要类型和函数，方便外部使用

// Configuration related types | 配置相关类型
type (
	Config                     = config.Config
	CookieConfig               = config.CookieConfig
	TokenStyle                 = config.TokenStyle
	PermissionAndRoleOperation = config.PermissionAndRoleOperation // Combine op for permission-set × role-set | 权限组×角色组组合运算
)

// Token style constants | Token风格常量
const (
	TokenStyleUUID      = config.TokenStyleUUID
	TokenStyleSimple    = config.TokenStyleSimple
	TokenStyleRandom32  = config.TokenStyleRandom32
	TokenStyleRandom64  = config.TokenStyleRandom64
	TokenStyleRandom128 = config.TokenStyleRandom128
	TokenStyleJWT       = config.TokenStyleJWT
	TokenStyleHash      = config.TokenStyleHash
	TokenStyleTimestamp = config.TokenStyleTimestamp
	TokenStyleTik       = config.TokenStyleTik
)

// Permission/role combine operation constants | 权限组与角色组组合运算常量
const (
	PermissionAndRoleOperationAND = config.PermissionAndRoleOperationAND // Both sets must pass | 两组都通过
	PermissionAndRoleOperationOR  = config.PermissionAndRoleOperationOR  // Either set may pass | 任一组通过
)

// Core types | 核心类型
type (
	Manager             = manager.Manager
	TokenInfo           = manager.TokenInfo
	Session             = session.Session
	TokenGenerator      = token.Generator
	SaTokenContext      = context.SaTokenContext
	Builder             = builder.Builder
	NonceManager        = security.NonceManager
	RefreshTokenInfo    = security.RefreshTokenInfo
	RefreshTokenManager = security.RefreshTokenManager
	OAuth2Server        = oauth2.OAuth2Server
	OAuth2Client        = oauth2.Client
	OAuth2AccessToken   = oauth2.AccessToken
	OAuth2GrantType     = oauth2.GrantType
	PathAuthConfig      = router.PathAuthConfig
	AuthResult          = router.AuthResult
	ApiKeyInfo          = security.ApiKeyInfo
	ApiKeyManager       = security.ApiKeyManager
	TempTokenInfo       = security.TempTokenInfo
	TempTokenManager    = security.TempTokenManager
	SameTokenTemplate   = security.SameTokenTemplate
)

// Adapter interfaces | 适配器接口
type (
	Storage        = adapter.Storage
	RequestContext = adapter.RequestContext
	TokenSource    = adapter.TokenSource
	FormReader     = adapter.FormReader
	ValueSetter    = adapter.ValueSetter
)

// Event related types | 事件相关类型
type (
	EventListener  = listener.Listener
	EventManager   = listener.Manager
	EventData      = listener.EventData
	Event          = listener.Event
	ListenerFunc   = listener.ListenerFunc
	ListenerConfig = listener.ListenerConfig
)

// Event constants | 事件常量
const (
	EventLogin           = listener.EventLogin
	EventLogout          = listener.EventLogout
	EventKickout         = listener.EventKickout
	EventDisable         = listener.EventDisable
	EventUntie           = listener.EventUntie
	EventRenew           = listener.EventRenew
	EventCreateSession   = listener.EventCreateSession
	EventDestroySession  = listener.EventDestroySession
	EventPermissionCheck = listener.EventPermissionCheck
	EventRoleCheck       = listener.EventRoleCheck
	EventAll             = listener.EventAll
)

const (
	GrantTypeAuthorizationCode = oauth2.GrantTypeAuthorizationCode
	GrantTypeRefreshToken      = oauth2.GrantTypeRefreshToken
	GrantTypeClientCredentials = oauth2.GrantTypeClientCredentials
	GrantTypePassword          = oauth2.GrantTypePassword
)

// ============ Utility Functions | 工具函数 ============

var (
	// String utilities | 字符串工具
	RandomString        = utils.RandomString
	RandomNumericString = utils.RandomNumericString
	RandomAlphanumeric  = utils.RandomAlphanumeric
	IsEmpty             = utils.IsEmpty
	IsNotEmpty          = utils.IsNotEmpty
	DefaultString       = utils.DefaultString

	// Slice utilities | 切片工具
	ContainsString = utils.ContainsString
	RemoveString   = utils.RemoveString
	UniqueStrings  = utils.UniqueStrings
	MergeStrings   = utils.MergeStrings
	FilterStrings  = utils.FilterStrings
	MapStrings     = utils.MapStrings

	// Pattern matching | 模式匹配
	MatchPattern = utils.MatchPattern

	// Router utilities | 路由工具
	MatchPath         = router.MatchPath
	MatchAny          = router.MatchAny
	NeedAuth          = router.NeedAuth
	ProcessAuth       = router.ProcessAuth
	NewPathAuthConfig = router.NewPathAuthConfig

	// Duration utilities | 时长工具
	FormatDuration = utils.FormatDuration
	ParseDuration  = utils.ParseDuration

	// Hash & Encoding | 哈希和编码
	SHA256Hash   = utils.SHA256Hash
	Base64Encode = utils.Base64Encode
	Base64Decode = utils.Base64Decode

	// Crypto utilities | 加密工具
	MD5Hash      = utils.MD5Hash
	SHA1Hash     = utils.SHA1Hash
	AESEncrypt   = utils.AESEncrypt
	AESDecrypt   = utils.AESDecrypt
	PasswordHash = utils.PasswordHash
	GenerateSalt = utils.GenerateSalt

	// Token read helpers → integrations + SaTokenContext
	ResolveTokenName     = context.ResolveTokenName
	ReadTokenFromRequest = context.ReadTokenFromRequest
)

// ============ Factory Functions | 工厂函数 ============

// DefaultConfig Returns default configuration | 返回默认配置
func DefaultConfig() *Config {
	return config.DefaultConfig()
}

// Option configures New | New 的选项
type Option = manager.Option

// New builds a Manager and validates its configuration | 创建 Manager 并校验配置
func New(storage Storage, opts ...Option) (*Manager, error) {
	return manager.New(storage, opts...)
}

// Options of New | New 的选项函数
var (
	WithConfig       = manager.WithConfig
	WithStpInterface = manager.WithStpInterface
	WithLogger       = manager.WithLogger
)

// NewManager Creates a new authentication manager | 创建新的认证管理器
func NewManager(storage Storage, cfg *Config) *Manager {
	return manager.NewManager(storage, cfg)
}

// NewContext Creates a new Sa-Token context | 创建新的Sa-Token上下文
func NewContext(ctx RequestContext, mgr *Manager) *SaTokenContext {
	return context.NewContext(ctx, mgr)
}

// NewSession Creates a new session | 创建新的Session
func NewSession(id string, storage Storage, prefix string) *Session {
	return session.NewSession(id, storage, prefix)
}

// LoadSession Loads an existing session | 加载已存在的Session
func LoadSession(ctx stdcontext.Context, id string, storage Storage, prefix string) (*Session, error) {
	return session.Load(ctx, id, storage, prefix)
}

// NewTokenGenerator Creates a new token generator | 创建新的Token生成器
func NewTokenGenerator(cfg *Config) *TokenGenerator {
	return token.NewGenerator(cfg)
}

// NewEventManager Creates a new event manager | 创建新的事件管理器
func NewEventManager() *EventManager {
	return listener.NewManager()
}

// NewBuilder Creates a new builder for fluent configuration | 创建新的Builder构建器（用于流式配置）
func NewBuilder() *Builder {
	return builder.NewBuilder()
}

// NewNonceManager Creates a new nonce manager | 创建新的Nonce管理器
func NewNonceManager(storage Storage, prefix string, ttl ...int64) *NonceManager {
	var duration time.Duration
	if len(ttl) > 0 && ttl[0] > 0 {
		duration = time.Duration(ttl[0]) * time.Second
	}
	return security.NewNonceManager(storage, prefix, duration)
}

// NewRefreshTokenManager Creates a new refresh token manager | 创建新的刷新令牌管理器
func NewRefreshTokenManager(storage Storage, prefix string, cfg *Config) *RefreshTokenManager {
	return security.NewRefreshTokenManager(storage, prefix, manager.TokenKeyPrefix, cfg)
}

// NewOAuth2Server Creates a new OAuth2 server | 创建新的OAuth2服务器
func NewOAuth2Server(storage Storage, prefix string) *OAuth2Server {
	return oauth2.NewOAuth2Server(storage, prefix)
}

// NewApiKeyManager Creates a new API key manager | 创建新的API Key管理器
func NewApiKeyManager(storage Storage, prefix string) *ApiKeyManager {
	return security.NewApiKeyManager(storage, prefix)
}

// NewTempTokenManager Creates a new temp token manager | 创建新的临时Token管理器
func NewTempTokenManager(storage Storage, prefix string) *TempTokenManager {
	return security.NewTempTokenManager(storage, prefix)
}

// NewSameTokenTemplate Creates a new same-token template | 创建新的服务间调用令牌管理器
func NewSameTokenTemplate(storage Storage, prefix string, timeout time.Duration) *SameTokenTemplate {
	return security.NewSameTokenTemplate(storage, prefix, timeout)
}
