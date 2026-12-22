package config

import (
	"cmp"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/pool"
)

// TokenStyle Token generation style | Token生成风格
type TokenStyle string

const (
	// TokenStyleUUID UUID style | UUID风格
	TokenStyleUUID TokenStyle = "uuid"
	// TokenStyleSimple Simple random string | 简单随机字符串
	TokenStyleSimple TokenStyle = "simple"
	// TokenStyleRandom32 32-bit random string | 32位随机字符串
	TokenStyleRandom32 TokenStyle = "random32"
	// TokenStyleRandom64 64-bit random string | 64位随机字符串
	TokenStyleRandom64 TokenStyle = "random64"
	// TokenStyleRandom128 128-bit random string | 128位随机字符串
	TokenStyleRandom128 TokenStyle = "random128"
	// TokenStyleJWT JWT style | JWT风格
	TokenStyleJWT TokenStyle = "jwt"
	// TokenStyleHash SHA256 hash-based style | SHA256哈希风格
	TokenStyleHash TokenStyle = "hash"
	// TokenStyleTimestamp Timestamp-based style | 时间戳风格
	TokenStyleTimestamp TokenStyle = "timestamp"
	// TokenStyleTik Short ID style (like TikTok) | Tik风格短ID（类似抖音）
	TokenStyleTik TokenStyle = "tik"
)

// SameSiteMode Cookie SameSite attribute values | Cookie的SameSite属性值
type SameSiteMode string

const (
	// SameSiteStrict Strict mode | 严格模式
	SameSiteStrict SameSiteMode = "Strict"
	// SameSiteLax Lax mode | 宽松模式
	SameSiteLax SameSiteMode = "Lax"
	// SameSiteNone None mode | 无限制模式
	SameSiteNone SameSiteMode = "None"
)

// Default configuration constants | 默认配置常量
const (
	DefaultTokenName = "satoken"
	// MinJwtSecretLength is the shortest accepted JWT signing key, the output size
	// of HS256.
	// MinJwtSecretLength 是可接受的最短 JWT 签名密钥长度，即 HS256 的输出长度。
	MinJwtSecretLength   = 32
	DefaultTimeout       = 2592000 // 30 days in seconds | 30天（秒）
	DefaultMaxLoginCount = 12      // Maximum concurrent logins | 最大并发登录数
	DefaultCookiePath    = "/"
	NoLimit              = -1 // No limit flag | 不限制标志
)

// IsValid checks if the TokenStyle is valid | 检查TokenStyle是否有效
func (ts TokenStyle) IsValid() bool {
	switch ts {
	case TokenStyleUUID, TokenStyleSimple, TokenStyleRandom32,
		TokenStyleRandom64, TokenStyleRandom128, TokenStyleJWT,
		TokenStyleHash, TokenStyleTimestamp, TokenStyleTik:
		return true
	default:
		return false
	}
}

// PermissionAndRoleOperation combines the permission-set result with the role-set result.
// PermissionAndRoleOperation 权限组结果与角色组结果之间的组合运算。
// Within each list, multiple permissions/roles remain OR (same as CheckPermission variadic);
// 注意：组内多权限/多角色仍为 OR（与现网 CheckPermission 变参一致）；
// this enum only describes how the two set-results are combined.
// 本枚举只描述「权限组是否通过」与「角色组是否通过」之间的关系。
type PermissionAndRoleOperation string

const (
	// PermissionAndRoleOperationAND requires both permission-set and role-set to pass | 权限组与角色组都必须通过
	PermissionAndRoleOperationAND PermissionAndRoleOperation = "AND"
	// PermissionAndRoleOperationOR requires either permission-set or role-set to pass | 权限组或角色组任一通过即可
	PermissionAndRoleOperationOR PermissionAndRoleOperation = "OR"
)

// IsValid reports whether op is a known combine operator.
// Empty string means independent mode (handled by annotation layer) and is not a valid combine op.
// IsValid 报告运算子是否为已知组合值（空串表示独立模式，由注解层解释，不算合法组合算子）
func (op PermissionAndRoleOperation) IsValid() bool {
	switch op {
	case PermissionAndRoleOperationAND, PermissionAndRoleOperationOR:
		return true
	default:
		return false
	}
}

// ReplacedRange selects which sessions a new login replaces.
// ReplacedRange 决定新登录顶掉哪些会话。
type ReplacedRange string

const (
	// ReplacedCurrentDevice replaces the session of the same device | 顶掉同一设备的会话
	ReplacedCurrentDevice ReplacedRange = "CURR_DEVICE"
	// ReplacedAllDevices replaces the sessions of every device | 顶掉所有设备的会话
	ReplacedAllDevices ReplacedRange = "ALL_DEVICE"
)

// OverflowLogoutMode selects how the oldest session is removed when an account
// exceeds MaxLoginCount.
// OverflowLogoutMode 决定账号超过 MaxLoginCount 时如何移除最早的会话。
type OverflowLogoutMode string

const (
	// OverflowLogout logs the session out | 注销
	OverflowLogout OverflowLogoutMode = "LOGOUT"
	// OverflowKickout marks the token as kicked out | 踢下线
	OverflowKickout OverflowLogoutMode = "KICKOUT"
	// OverflowReplaced marks the token as replaced | 顶下线
	OverflowReplaced OverflowLogoutMode = "REPLACED"
)

// Config Sa-Token configuration | Sa-Token配置
type Config struct {
	// TokenName Token name (also used as Cookie name) | Token名称（同时也是Cookie名称）
	TokenName string

	// Timeout Token expiration time in seconds, -1 for never expire | Token超时时间（单位：秒，-1代表永不过期）
	Timeout int64

	// MaxRefresh Threshold for triggering async token renewal (in seconds) | Token自动续期触发阈值（单位：秒，当剩余有效期低于该值时触发异步续期 -1或0代表不限制）
	MaxRefresh int64

	// RenewInterval Minimum interval between token renewals, in seconds | Token最小续期间隔（单位：秒，同一个Token在此时间内只会续期一次 -1或0代表不限制）
	RenewInterval int64

	// ActiveTimeout Token minimum activity frequency in seconds. If Token is not accessed for this time, it will be frozen. -1 means no limit | Token最低活跃频率（单位：秒），如果Token超过此时间没有访问，则会被冻结。-1代表不限制，永不冻结
	ActiveTimeout int64

	// IsConcurrent Allow concurrent login for the same account (true=allow concurrent login, false=new login kicks out old login) | 是否允许同一账号并发登录（为true时允许一起登录，为false时新登录挤掉旧登录）
	IsConcurrent bool

	// IsShare Share the same Token for concurrent logins (true=share one Token, false=create new Token for each login) | 在多人登录同一账号时，是否共用一个Token（为true时所有登录共用一个Token，为false时每次登录新建一个Token）
	IsShare bool

	// MaxLoginCount Maximum number of concurrent logins for the same account, -1 means no limit (only effective when IsConcurrent=true and IsShare=false) | 同一账号最大登录数量，-1代表不限（只有在IsConcurrent=true，IsShare=false时此配置才有效）
	MaxLoginCount int

	// IsReadQuery reads the token from the URL query. Off by default: URLs end up
	// in access logs and Referer headers.
	// IsReadQuery 是否从 URL 查询参数读取 Token。默认关闭：URL 会进入访问日志和 Referer。
	IsReadQuery bool

	// IsReadHeader Try to read Token from HTTP Header (default: true, recommended) | 是否尝试从Header里读取Token（默认：true，推荐）
	IsReadHeader bool

	// IsReadCookie Try to read Token from Cookie (default: false) | 是否尝试从Cookie里读取Token（默认：false）
	IsReadCookie bool

	// TokenStyle Token generation style | Token风格
	TokenStyle TokenStyle

	// DataRefreshPeriod Auto-refresh period in seconds, -1 means no auto-refresh | 自动续签（单位：秒），-1代表不自动续签
	DataRefreshPeriod int64

	// TokenSessionCheckLogin Check if Token-Session is kicked out when logging in (true=check on login, false=skip check) | Token-Session在登录时是否检查（true=登录时验证是否被踢下线，false=不作此检查）
	TokenSessionCheckLogin bool

	// AutoRenew Auto-renew Token expiration time on each validation | 是否自动续期（每次验证Token时，都会延长Token的有效期）
	AutoRenew bool

	// JwtSecretKey JWT secret key (only effective when TokenStyle=JWT) | JWT密钥（只有TokenStyle=JWT时，此配置才生效）
	JwtSecretKey string

	// IsLog Enable operation logging | 是否输出操作日志
	IsLog bool

	// IsPrintBanner Print startup banner (default: true) | 是否打印启动 Banner（默认：true）
	IsPrintBanner bool

	// KeyPrefix Storage key prefix for Redis isolation (default: "satoken:") | 存储键前缀，用于Redis隔离（默认："satoken:"）
	// Empty string: no global key-prefix segment for stored keys | 空字符串表示键名不加统一前缀片段
	KeyPrefix string

	// CookieConfig Cookie configuration | Cookie配置
	CookieConfig *CookieConfig

	// RenewPoolConfig Configuration for renewal pool manager | 续期池配置
	RenewPoolConfig *pool.RenewPoolConfig

	// LoginType realm tag for multi-account setups (default "login") | 多账号体系标识
	LoginType string

	// RightNowCreateTokenSession eagerly create Token-Session on login | 登录时立即创建 Token-Session
	RightNowCreateTokenSession bool

	// IsLogoutKeepTokenSession keep Token-Session after logout | 注销后保留 Token-Session
	IsLogoutKeepTokenSession bool

	// ReplacedRange overrun logout scope | 顶号下线范围
	ReplacedRange ReplacedRange

	// OverflowLogoutMode applies when MaxLoginCount is exceeded | 超过 MaxLoginCount 时的处理方式
	OverflowLogoutMode OverflowLogoutMode

	// TokenPrefix bearer prefix in header e.g. "Bearer " | Token 前缀
	// 推荐写法带尾部空格，如 "Bearer "，与 Java TOKEN_CONNECTOR_CHAT 空格拼接语义对齐
	TokenPrefix string

	// CookieAutoFillPrefix 读取 Cookie 时是否自动拼接 TokenPrefix
	// Cookie 不支持存储空格，因此 Cookie 中只存裸 token；开启后读取时先拼前缀再走统一裁剪逻辑
	// 默认 false（与 Java Sa-Token cookieAutoFillPrefix 同源）
	CookieAutoFillPrefix bool

	// SafeAuthDefaultService default second-level auth service tag | 二级认证默认 service
	SafeAuthDefaultService string

	// RememberMeTimeout Token timeout for remember-me login (seconds), -1 for never expire | 记住我模式下Token超时时间（秒），-1代表永不过期
	RememberMeTimeout int64

	// RefreshTokenTimeout is the lifetime of a refresh token in seconds, counted
	// from the sign-in; rotation does not extend it. Default 30 days.
	// RefreshTokenTimeout 是刷新令牌的有效期（秒），从登录时起算，轮换不延长。默认 30 天。
	RefreshTokenTimeout int64

	// RefreshAccessTimeout is the lifetime in seconds of an access token issued
	// by LoginWithRefreshToken or by a refresh. Such a token is not renewed.
	// Default 2 hours.
	// RefreshAccessTimeout 是 LoginWithRefreshToken 或刷新所签发访问令牌的有效期（秒），
	// 这类令牌不续期。默认 2 小时。
	RefreshAccessTimeout int64

	// RefreshReuseGrace is how long, in seconds, a spent refresh token may be
	// presented again without ending its chain. 0 disables the grace. Default 10.
	// RefreshReuseGrace 是已用过的刷新令牌可再次出示而不终结整条链的时长（秒）。
	// 0 表示不设宽限。默认 10。
	RefreshReuseGrace int64

	// SameTokenTimeout same-token validity in seconds (default 86400 = 24h) | 服务间调用令牌有效期（秒）
	SameTokenTimeout int64

	// CheckSameToken enable same-token checking globally | 是否启用服务间调用令牌校验
	CheckSameToken bool

	// SsoServer optional SSO server plugin config | SSO 服务端子配置
	SsoServer *SsoServerPluginConfig

	// SsoClient optional SSO client plugin config | SSO 客户端子配置
	SsoClient *SsoClientPluginConfig

	// OAuth2Server optional OAuth2 server plugin config | OAuth2 服务端子配置
	OAuth2Server *OAuth2ServerPluginConfig
}

// SsoServerPluginConfig placeholder for plugins/sso/server | SSO Server 插件配置占位
type SsoServerPluginConfig struct {
	TicketTimeoutSec int64
	AllowURL         string
	IsSlo            bool
	SecretKey        string
}

// SsoClientPluginConfig placeholder for plugins/sso/client | SSO Client 插件配置占位
type SsoClientPluginConfig struct {
	ServerURL string
	ClientID  string
	SecretKey string
	AllowURL  string
}

// OAuth2ServerPluginConfig placeholder for extended OAuth2 routes | OAuth2 插件配置占位
type OAuth2ServerPluginConfig struct {
	AuthorizePath string
	TokenPath     string
	RefreshPath   string
	RevokePath    string
}

// CookieConfig Cookie configuration | Cookie配置
type CookieConfig struct {
	// Domain Cookie domain | 作用域
	Domain string

	// Path Cookie path | 路径
	Path string

	// Secure Only effective under HTTPS | 是否只在HTTPS下生效
	Secure bool

	// HttpOnly Prevent JavaScript access to Cookie | 是否禁止JS操作Cookie
	HttpOnly bool

	// SameSite SameSite attribute (Strict, Lax, None) | SameSite属性（Strict、Lax、None）
	SameSite SameSiteMode

	// MaxAge Cookie expiration time in seconds | 过期时间（单位：秒）
	MaxAge int
}

// DefaultConfig Returns default configuration | 返回默认配置
func DefaultConfig() *Config {
	return &Config{
		TokenName:                  DefaultTokenName,
		Timeout:                    DefaultTimeout,
		MaxRefresh:                 DefaultTimeout / 2,
		RenewInterval:              NoLimit,
		ActiveTimeout:              NoLimit,
		IsConcurrent:               true,
		IsShare:                    true,
		MaxLoginCount:              DefaultMaxLoginCount,
		IsReadQuery:                false,
		IsReadHeader:               true,
		IsReadCookie:               false,
		TokenStyle:                 TokenStyleUUID,
		DataRefreshPeriod:          NoLimit,
		TokenSessionCheckLogin:     true,
		AutoRenew:                  true,
		JwtSecretKey:               "",
		IsLog:                      false,
		IsPrintBanner:              true,
		KeyPrefix:                  "satoken:",
		LoginType:                  "login",
		RightNowCreateTokenSession: false,
		IsLogoutKeepTokenSession:   false,
		ReplacedRange:              ReplacedCurrentDevice,
		OverflowLogoutMode:         OverflowLogout,
		TokenPrefix:                "",
		CookieAutoFillPrefix:       false,
		SafeAuthDefaultService:     "important",
		RememberMeTimeout:          7776000, // 90 days, longer than an ordinary login | 90 天，须长于普通登录
		SameTokenTimeout:           86400,   // 24 hours | 24小时
		RefreshTokenTimeout:        defaultRefreshTokenTimeout,
		RefreshAccessTimeout:       defaultRefreshAccessTimeout,
		RefreshReuseGrace:          10,
		CheckSameToken:             false,
		CookieConfig: &CookieConfig{
			Domain:   "",
			Path:     DefaultCookiePath,
			Secure:   false,
			HttpOnly: true,
			SameSite: SameSiteLax,
			MaxAge:   0,
		},
	}
}

// canonical ignores case and surrounding space | 忽略大小写与首尾空格
func (r ReplacedRange) canonical() ReplacedRange {
	return ReplacedRange(strings.ToUpper(strings.TrimSpace(string(r))))
}

func (m OverflowLogoutMode) canonical() OverflowLogoutMode {
	return OverflowLogoutMode(strings.ToUpper(strings.TrimSpace(string(m))))
}

// Normalize fills the values a partially populated Config leaves open and keeps
// MaxRefresh within Timeout. It modifies c; constructors call it on a copy.
// Normalize 补齐部分填写的 Config 中空缺的值，并把 MaxRefresh 限制在 Timeout 以内。
// 它会修改 c；构造函数对副本调用。
func (c *Config) Normalize() {
	if c.TokenStyle == "" {
		c.TokenStyle = TokenStyleUUID
	}
	// An empty name already means the Authorization header | 空名称本来就表示 Authorization 头
	if c.TokenName == "" {
		c.TokenName = "Authorization"
	}
	c.ReplacedRange = cmp.Or(c.ReplacedRange.canonical(), ReplacedCurrentDevice)
	c.OverflowLogoutMode = cmp.Or(c.OverflowLogoutMode.canonical(), OverflowLogout)
	// A Config that enables no source could read tokens from nowhere but the
	// query string; the header is the expected default.
	// 一个来源都没开启的 Config 只能从 query 读 Token；期望的默认来源是 Header。
	if !c.IsReadHeader && !c.IsReadCookie && !c.IsReadQuery {
		c.IsReadHeader = true
	}
	if c.Timeout != NoLimit && c.MaxRefresh > c.Timeout {
		c.MaxRefresh = max(c.Timeout/2, 1)
	}
}

// Validate checks the configuration without modifying it.
// Validate 校验配置且不修改它。
func (c *Config) Validate() error {
	if c.TokenName == "" {
		return errors.New("TokenName cannot be empty")
	}

	// A misspelled mode would silently take the default branch | 写错的取值会悄悄走默认分支
	switch c.ReplacedRange.canonical() {
	case "", ReplacedCurrentDevice, ReplacedAllDevices:
	default:
		return fmt.Errorf("invalid ReplacedRange: %s", c.ReplacedRange)
	}
	switch c.OverflowLogoutMode.canonical() {
	case "", OverflowLogout, OverflowKickout, OverflowReplaced:
	default:
		return fmt.Errorf("invalid OverflowLogoutMode: %s", c.OverflowLogoutMode)
	}

	// Check TokenStyle
	if !c.TokenStyle.IsValid() {
		return fmt.Errorf("invalid TokenStyle: %s", c.TokenStyle)
	}

	// Check JWT secret key when using JWT style
	if c.TokenStyle == TokenStyleJWT && c.JwtSecretKey == "" {
		return errors.New("JwtSecretKey is required when TokenStyle is JWT")
	}
	// A short HMAC key can be found by brute force from any issued token.
	// HMAC 密钥过短时，拿到任意一个令牌即可暴力破解。
	if c.TokenStyle == TokenStyleJWT && len(c.JwtSecretKey) < MinJwtSecretLength {
		return fmt.Errorf("JwtSecretKey must be at least %d bytes", MinJwtSecretLength)
	}

	// Check Timeout
	if c.Timeout < NoLimit {
		return fmt.Errorf("Timeout must be >= -1, got: %d", c.Timeout)
	}

	// Check MaxRefresh
	if c.MaxRefresh < NoLimit {
		return fmt.Errorf("MaxRefresh must be >= -1, got: %d", c.MaxRefresh)
	}

	// Check RenewInterval
	if c.RenewInterval < NoLimit {
		return fmt.Errorf("RenewInterval must be >= -1, got: %d", c.RenewInterval)
	}

	// Refresh-token lifetimes; zero takes the default, see RefreshTTL.
	// 刷新令牌相关时长；0 取默认值，见 RefreshTTL。
	if c.RefreshAccessTimeout < 0 || c.RefreshTokenTimeout < 0 {
		return fmt.Errorf("RefreshTokenTimeout and RefreshAccessTimeout must not be negative, got: %d, %d", c.RefreshTokenTimeout, c.RefreshAccessTimeout)
	}
	if c.RefreshTTL() <= c.RefreshAccessTTL() {
		return fmt.Errorf("RefreshTokenTimeout (%s) must exceed RefreshAccessTimeout (%s)", c.RefreshTTL(), c.RefreshAccessTTL())
	}
	if c.RefreshReuseGrace < 0 || c.RefreshReuseGrace > maxRefreshReuseGrace || c.RefreshGrace() >= c.RefreshAccessTTL() {
		return fmt.Errorf("RefreshReuseGrace must be in [0, %d] and below RefreshAccessTimeout, got: %d", maxRefreshReuseGrace, c.RefreshReuseGrace)
	}

	// Check ActiveTimeout
	if c.ActiveTimeout < NoLimit {
		return fmt.Errorf("ActiveTimeout must be >= -1, got: %d", c.ActiveTimeout)
	}

	// Check MaxLoginCount
	if c.MaxLoginCount < NoLimit {
		return fmt.Errorf("MaxLoginCount must be >= -1, got: %d", c.MaxLoginCount)
	}

	// Check if at least one read source is enabled
	if !c.IsReadHeader && !c.IsReadCookie && !c.IsReadQuery {
		return errors.New("at least one of IsReadHeader, IsReadCookie, or IsReadQuery must be true")
	}

	// Browsers drop such a cookie, and it would travel over plain HTTP.
	// 浏览器会丢弃这种 Cookie，而且它会走明文 HTTP。
	if c.CookieConfig != nil && strings.EqualFold(string(c.CookieConfig.SameSite), string(SameSiteNone)) && !c.CookieConfig.Secure {
		return errors.New("CookieConfig.Secure must be true when SameSite is None")
	}

	// Validate RenewPoolConfig if set | 如果设置了续期池配置，进行验证
	if c.RenewPoolConfig != nil {
		// Check MinSize and MaxSize | 检查最小和最大协程池大小
		if c.RenewPoolConfig.MinSize <= 0 {
			return errors.New("RenewPoolConfig.MinSize must be > 0") // 最小协程池大小必须大于0
		}
		if c.RenewPoolConfig.MaxSize < c.RenewPoolConfig.MinSize {
			return errors.New("RenewPoolConfig.MaxSize must be >= RenewPoolConfig.MinSize") // 最大协程池大小必须大于等于最小协程池大小
		}

		// Check ScaleUpRate and ScaleDownRate | 检查扩容和缩容阈值
		if c.RenewPoolConfig.ScaleUpRate <= 0 || c.RenewPoolConfig.ScaleUpRate > 1 {
			return errors.New("RenewPoolConfig.ScaleUpRate must be between 0 and 1") // 扩容阈值必须在0和1之间
		}
		if c.RenewPoolConfig.ScaleDownRate < 0 || c.RenewPoolConfig.ScaleDownRate > 1 {
			return errors.New("RenewPoolConfig.ScaleDownRate must be between 0 and 1") // 缩容阈值必须在0和1之间
		}

		// Check CheckInterval | 检查检查间隔
		if c.RenewPoolConfig.CheckInterval <= 0 {
			return errors.New("RenewPoolConfig.CheckInterval must be a positive duration") // 检查间隔必须是一个正值
		}

		// Check Expiry | 检查过期时间
		if c.RenewPoolConfig.Expiry <= 0 {
			return errors.New("RenewPoolConfig.Expiry must be a positive duration") // 过期时间必须是正值
		}
	}

	return nil
}

// Clone Clone configuration | 克隆配置
func (c *Config) Clone() *Config {
	newConfig := *c
	if c.CookieConfig != nil {
		cookieConfig := *c.CookieConfig
		newConfig.CookieConfig = &cookieConfig
	}
	if c.SsoServer != nil {
		ss := *c.SsoServer
		newConfig.SsoServer = &ss
	}
	if c.SsoClient != nil {
		sc := *c.SsoClient
		newConfig.SsoClient = &sc
	}
	if c.OAuth2Server != nil {
		o2 := *c.OAuth2Server
		newConfig.OAuth2Server = &o2
	}
	return &newConfig
}

// EffectiveLoginType returns configured LoginType or default "login" | 返回生效的 LoginType
func (c *Config) EffectiveLoginType() string {
	if c == nil || c.LoginType == "" {
		return "login"
	}
	return c.LoginType
}

// SetTokenName Set Token name | 设置Token名称
func (c *Config) SetTokenName(name string) *Config {
	c.TokenName = name
	return c
}

// SetTimeout Set timeout duration | 设置超时时间
func (c *Config) SetTimeout(timeout int64) *Config {
	c.Timeout = timeout
	return c
}

// SetMaxRefresh Set threshold for async token renewal | 设置Token自动续期触发阈值
func (c *Config) SetMaxRefresh(refresh int64) *Config {
	c.MaxRefresh = refresh
	return c
}

// SetRenewInterval Set minimum interval between token renewals | 设置Token最小续期间隔
func (c *Config) SetRenewInterval(interval int64) *Config {
	c.RenewInterval = interval
	return c
}

// Defaults and bounds of the refresh-token settings | 刷新令牌配置的默认值与上限
const (
	defaultRefreshTokenTimeout  = 30 * 24 * 60 * 60 // 30 days | 30 天
	defaultRefreshAccessTimeout = 2 * 60 * 60       // 2 hours | 2 小时
	maxRefreshReuseGrace        = 60
)

// RefreshTTL is RefreshTokenTimeout as a duration, the default when a
// hand-built Config leaves it unset.
// RefreshTTL 是 RefreshTokenTimeout 对应的时长；手工构造的 Config 未设置时取默认值。
func (c *Config) RefreshTTL() time.Duration {
	if c.RefreshTokenTimeout <= 0 {
		return defaultRefreshTokenTimeout * time.Second
	}
	return time.Duration(c.RefreshTokenTimeout) * time.Second
}

// RefreshAccessTTL is RefreshAccessTimeout as a duration, the default when unset.
// RefreshAccessTTL 是 RefreshAccessTimeout 对应的时长；未设置时取默认值。
func (c *Config) RefreshAccessTTL() time.Duration {
	if c.RefreshAccessTimeout <= 0 {
		return defaultRefreshAccessTimeout * time.Second
	}
	return time.Duration(c.RefreshAccessTimeout) * time.Second
}

// RefreshGrace is RefreshReuseGrace as a duration; zero means strict.
// RefreshGrace 是 RefreshReuseGrace 对应的时长；0 表示严格模式。
func (c *Config) RefreshGrace() time.Duration {
	return time.Duration(max(c.RefreshReuseGrace, 0)) * time.Second
}

// SetActiveTimeout Set active timeout duration | 设置活跃超时时间
func (c *Config) SetActiveTimeout(timeout int64) *Config {
	c.ActiveTimeout = timeout
	return c
}

// SetIsConcurrent Set whether to allow concurrent login | 设置是否允许并发登录
func (c *Config) SetIsConcurrent(isConcurrent bool) *Config {
	c.IsConcurrent = isConcurrent
	return c
}

// SetIsShare Set whether to share Token | 设置是否共享Token
func (c *Config) SetIsShare(isShare bool) *Config {
	c.IsShare = isShare
	return c
}

// SetMaxLoginCount Set maximum login count | 设置最大登录数量
func (c *Config) SetMaxLoginCount(count int) *Config {
	c.MaxLoginCount = count
	return c
}

// SetIsReadQuery sets whether to read the token from the URL query | 设置是否从 URL 查询参数读取Token
func (c *Config) SetIsReadQuery(isReadQuery bool) *Config {
	c.IsReadQuery = isReadQuery
	return c
}

// SetIsReadHeader Set whether to read Token from header | 设置是否从Header读取Token
func (c *Config) SetIsReadHeader(isReadHeader bool) *Config {
	c.IsReadHeader = isReadHeader
	return c
}

// SetIsReadCookie Set whether to read Token from cookie | 设置是否从Cookie读取Token
func (c *Config) SetIsReadCookie(isReadCookie bool) *Config {
	c.IsReadCookie = isReadCookie
	return c
}

// SetTokenStyle Set Token generation style | 设置Token风格
func (c *Config) SetTokenStyle(style TokenStyle) *Config {
	c.TokenStyle = style
	return c
}

// SetDataRefreshPeriod Set data refresh period | 设置数据刷新周期
func (c *Config) SetDataRefreshPeriod(period int64) *Config {
	c.DataRefreshPeriod = period
	return c
}

// SetTokenSessionCheckLogin Set whether to check token session on login | 设置登录时是否检查token会话
func (c *Config) SetTokenSessionCheckLogin(check bool) *Config {
	c.TokenSessionCheckLogin = check
	return c
}

// SetJwtSecretKey Set JWT secret key | 设置JWT密钥
func (c *Config) SetJwtSecretKey(key string) *Config {
	c.JwtSecretKey = key
	return c
}

// SetAutoRenew Set whether to auto-renew Token | 设置是否自动续期
func (c *Config) SetAutoRenew(autoRenew bool) *Config {
	c.AutoRenew = autoRenew
	return c
}

// SetIsLog Set whether to enable logging | 设置是否输出日志
func (c *Config) SetIsLog(isLog bool) *Config {
	c.IsLog = isLog
	return c
}

// SetIsPrintBanner Set whether to print banner | 设置是否打印Banner
func (c *Config) SetIsPrintBanner(isPrint bool) *Config {
	c.IsPrintBanner = isPrint
	return c
}

// SetKeyPrefix Set storage key prefix | 设置存储键前缀
func (c *Config) SetKeyPrefix(prefix string) *Config {
	c.KeyPrefix = prefix
	return c
}

// SetCookieConfig Set cookie configuration | 设置Cookie配置
func (c *Config) SetCookieConfig(cookieConfig *CookieConfig) *Config {
	c.CookieConfig = cookieConfig
	return c
}

// SetRenewPoolConfig Set renewal pool configuration | 设置续期池配置
func (c *Config) SetRenewPoolConfig(renewPoolConfig *pool.RenewPoolConfig) *Config {
	c.RenewPoolConfig = renewPoolConfig
	return c
}

// SetTokenPrefix 设置 Token 前缀（如 "Bearer "）
func (c *Config) SetTokenPrefix(prefix string) *Config {
	c.TokenPrefix = prefix
	return c
}

// SetCookieAutoFillPrefix 设置是否在读取 Cookie 时自动拼接 TokenPrefix
func (c *Config) SetCookieAutoFillPrefix(auto bool) *Config {
	c.CookieAutoFillPrefix = auto
	return c
}
