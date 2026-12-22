package builder

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/banner"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/core/pool"
)

// Builder Sa-Token builder for fluent configuration | Sa-Token构建器，用于流式配置
type Builder struct {
	storage adapter.Storage
	config  *config.Config // Every setter writes here | 所有设置方法都写到这里
	options []manager.Option
}

// NewBuilder creates a new builder with default configuration | 创建新的构建器（使用默认配置）
func NewBuilder() *Builder {
	return &Builder{config: config.DefaultConfig()}
}

// Storage sets storage adapter | 设置存储适配器
func (b *Builder) Storage(storage adapter.Storage) *Builder {
	b.storage = storage
	return b
}

// TokenName sets token name | 设置Token名称
func (b *Builder) TokenName(name string) *Builder {
	b.config.TokenName = name
	return b
}

// Timeout sets timeout in seconds | 设置超时时间（秒）
func (b *Builder) Timeout(seconds int64) *Builder {
	b.config.Timeout = seconds
	return b
}

// TimeoutDuration sets timeout with duration | 设置超时时间（时间段）
func (b *Builder) TimeoutDuration(d time.Duration) *Builder {
	b.config.Timeout = int64(d.Seconds())
	return b
}

// MaxRefresh sets threshold for async token renewal | 设置Token自动续期触发阈值
func (b *Builder) MaxRefresh(seconds int64) *Builder {
	b.config.MaxRefresh = seconds
	return b
}

// RenewInterval sets minimum interval between token renewals | 设置Token最小续期间隔
func (b *Builder) RenewInterval(seconds int64) *Builder {
	b.config.RenewInterval = seconds
	return b
}

// ActiveTimeout sets active timeout in seconds | 设置活跃超时（秒）
func (b *Builder) ActiveTimeout(seconds int64) *Builder {
	b.config.ActiveTimeout = seconds
	return b
}

// IsConcurrent sets whether to allow concurrent login | 设置是否允许并发登录
func (b *Builder) IsConcurrent(concurrent bool) *Builder {
	b.config.IsConcurrent = concurrent
	return b
}

// IsShare sets whether to share token | 设置是否共享Token
func (b *Builder) IsShare(share bool) *Builder {
	b.config.IsShare = share
	return b
}

// MaxLoginCount sets maximum login count | 设置最大登录数量
func (b *Builder) MaxLoginCount(count int) *Builder {
	b.config.MaxLoginCount = count
	return b
}

// TokenStyle sets token generation style | 设置Token风格
func (b *Builder) TokenStyle(style config.TokenStyle) *Builder {
	b.config.TokenStyle = style
	return b
}

// AutoRenew sets whether to auto-renew token | 设置是否自动续期
func (b *Builder) AutoRenew(autoRenew bool) *Builder {
	b.config.AutoRenew = autoRenew
	return b
}

// JwtSecretKey sets JWT secret key | 设置JWT密钥
func (b *Builder) JwtSecretKey(key string) *Builder {
	b.config.JwtSecretKey = key
	return b
}

// IsLog sets whether to enable logging | 设置是否输出日志
func (b *Builder) IsLog(isLog bool) *Builder {
	b.config.IsLog = isLog
	return b
}

// IsPrintBanner sets whether to print startup banner | 设置是否打印启动Banner
func (b *Builder) IsPrintBanner(isPrint bool) *Builder {
	b.config.IsPrintBanner = isPrint
	return b
}

// IsReadQuery sets whether to read token from the URL query | 设置是否从 URL 查询参数读取Token
func (b *Builder) IsReadQuery(isRead bool) *Builder {
	b.config.IsReadQuery = isRead
	return b
}

// IsReadHeader sets whether to read token from header | 设置是否从Header读取Token
func (b *Builder) IsReadHeader(isRead bool) *Builder {
	b.config.IsReadHeader = isRead
	return b
}

// IsReadCookie sets whether to read token from cookie | 设置是否从Cookie读取Token
func (b *Builder) IsReadCookie(isRead bool) *Builder {
	b.config.IsReadCookie = isRead
	return b
}

// DataRefreshPeriod sets data refresh period | 设置数据刷新周期
func (b *Builder) DataRefreshPeriod(seconds int64) *Builder {
	b.config.DataRefreshPeriod = seconds
	return b
}

// TokenSessionCheckLogin sets whether to check token session on login | 设置登录时是否检查Token会话
func (b *Builder) TokenSessionCheckLogin(check bool) *Builder {
	b.config.TokenSessionCheckLogin = check
	return b
}

// CookieDomain sets cookie domain | 设置Cookie域名
func (b *Builder) CookieDomain(domain string) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.Domain = domain
	return b
}

// CookiePath sets cookie path | 设置Cookie路径
func (b *Builder) CookiePath(path string) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.Path = path
	return b
}

// CookieSecure sets cookie secure flag | 设置Cookie的Secure标志
func (b *Builder) CookieSecure(secure bool) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.Secure = secure
	return b
}

// CookieHttpOnly sets cookie httpOnly flag | 设置Cookie的HttpOnly标志
func (b *Builder) CookieHttpOnly(httpOnly bool) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.HttpOnly = httpOnly
	return b
}

// CookieSameSite sets cookie sameSite attribute | 设置Cookie的SameSite属性
func (b *Builder) CookieSameSite(sameSite config.SameSiteMode) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.SameSite = sameSite
	return b
}

// CookieMaxAge sets cookie max age | 设置Cookie的最大年龄
func (b *Builder) CookieMaxAge(maxAge int) *Builder {
	if b.config.CookieConfig == nil {
		b.config.CookieConfig = &config.CookieConfig{}
	}
	b.config.CookieConfig.MaxAge = maxAge
	return b
}

// CookieConfig sets complete cookie configuration | 设置完整的Cookie配置
func (b *Builder) CookieConfig(cfg *config.CookieConfig) *Builder {
	b.config.CookieConfig = cfg
	return b
}

// RenewPoolConfig sets the token renewal pool configuration | 设置Token续期池配置
func (b *Builder) RenewPoolConfig(cfg *pool.RenewPoolConfig) *Builder {
	b.config.RenewPoolConfig = cfg
	return b
}

// RefreshTokenTimeout sets the refresh-token lifetime in seconds | 设置刷新令牌有效期（秒）
func (b *Builder) RefreshTokenTimeout(seconds int64) *Builder {
	b.config.RefreshTokenTimeout = seconds
	return b
}

// RefreshAccessTimeout sets the lifetime in seconds of access tokens of
// refresh-token sign-ins.
// RefreshAccessTimeout 设置刷新令牌登录所用访问令牌的有效期（秒）。
func (b *Builder) RefreshAccessTimeout(seconds int64) *Builder {
	b.config.RefreshAccessTimeout = seconds
	return b
}

// RefreshReuseGrace sets the reuse grace of a spent refresh token in seconds, 0
// for none.
// RefreshReuseGrace 设置已用刷新令牌的宽限秒数，0 表示不设。
func (b *Builder) RefreshReuseGrace(seconds int64) *Builder {
	b.config.RefreshReuseGrace = seconds
	return b
}

// RememberMeTimeout sets the remember-me token timeout in seconds | 设置记住我模式Token超时时间（秒）
func (b *Builder) RememberMeTimeout(seconds int64) *Builder {
	b.config.RememberMeTimeout = seconds
	return b
}

// KeyPrefix sets storage key prefix | 设置存储键前缀
// Automatically adds ":" suffix if not present (except for empty string) | 自动添加 ":" 后缀（空字符串除外）
// Examples: "satoken" -> "satoken:", "myapp" -> "myapp:", "" -> ""
// An empty string selects the default prefix "satoken:" | 空字符串表示使用默认前缀 "satoken:"
func (b *Builder) KeyPrefix(prefix string) *Builder {
	// 如果前缀不为空且不以 : 结尾，自动添加 :
	if prefix != "" && !strings.HasSuffix(prefix, ":") {
		b.config.KeyPrefix = prefix + ":"
	} else {
		b.config.KeyPrefix = prefix
	}
	return b
}

// NeverExpire sets token to never expire | 设置Token永不过期
func (b *Builder) NeverExpire() *Builder {
	b.config.Timeout = config.NoLimit
	return b
}

// NoActiveTimeout disables active timeout | 禁用活跃超时
func (b *Builder) NoActiveTimeout() *Builder {
	b.config.ActiveTimeout = config.NoLimit
	return b
}

// UnlimitedLogin allows unlimited concurrent logins | 允许无限并发登录
func (b *Builder) UnlimitedLogin() *Builder {
	b.config.MaxLoginCount = config.NoLimit
	return b
}

// LoginType sets the realm tag of a multi-account setup | 设置多账号体系标识
func (b *Builder) LoginType(v string) *Builder {
	b.config.LoginType = v
	return b
}

// RightNowCreateTokenSession sets whether to create the token session on login | 设置登录时是否立即创建 Token-Session
func (b *Builder) RightNowCreateTokenSession(v bool) *Builder {
	b.config.RightNowCreateTokenSession = v
	return b
}

// IsLogoutKeepTokenSession sets whether logout keeps the token session | 设置注销后是否保留 Token-Session
func (b *Builder) IsLogoutKeepTokenSession(v bool) *Builder {
	b.config.IsLogoutKeepTokenSession = v
	return b
}

// ReplacedRange sets which sessions a new login replaces | 设置新登录顶掉哪些会话
func (b *Builder) ReplacedRange(v config.ReplacedRange) *Builder {
	b.config.ReplacedRange = v
	return b
}

// OverflowLogoutMode sets how an overflowing session is removed | 设置超过登录数量时的处理方式
func (b *Builder) OverflowLogoutMode(v config.OverflowLogoutMode) *Builder {
	b.config.OverflowLogoutMode = v
	return b
}

// TokenPrefix sets the token prefix, such as "Bearer " | 设置Token 前缀，如 "Bearer "
func (b *Builder) TokenPrefix(v string) *Builder {
	b.config.TokenPrefix = v
	return b
}

// CookieAutoFillPrefix sets whether to add the prefix to cookie tokens | 设置读取 Cookie 时是否拼接前缀
func (b *Builder) CookieAutoFillPrefix(v bool) *Builder {
	b.config.CookieAutoFillPrefix = v
	return b
}

// SafeAuthDefaultService sets the default service of second-level auth | 设置二级认证默认 service
func (b *Builder) SafeAuthDefaultService(v string) *Builder {
	b.config.SafeAuthDefaultService = v
	return b
}

// SameTokenTimeout sets the same-token lifetime in seconds | 设置服务间调用令牌有效期（秒）
func (b *Builder) SameTokenTimeout(v int64) *Builder {
	b.config.SameTokenTimeout = v
	return b
}

// CheckSameToken sets whether same-token checking is enabled | 设置是否启用服务间调用令牌校验
func (b *Builder) CheckSameToken(v bool) *Builder {
	b.config.CheckSameToken = v
	return b
}

// SsoServer sets the SSO server plugin configuration | 设置SSO 服务端子配置
func (b *Builder) SsoServer(v *config.SsoServerPluginConfig) *Builder {
	b.config.SsoServer = v
	return b
}

// SsoClient sets the SSO client plugin configuration | 设置SSO 客户端子配置
func (b *Builder) SsoClient(v *config.SsoClientPluginConfig) *Builder {
	b.config.SsoClient = v
	return b
}

// OAuth2Server sets the OAuth2 server plugin configuration | 设置OAuth2 服务端子配置
func (b *Builder) OAuth2Server(v *config.OAuth2ServerPluginConfig) *Builder {
	b.config.OAuth2Server = v
	return b
}

// StpInterface sets the permission data source | 设置权限数据源
func (b *Builder) StpInterface(src manager.StpInterface) *Builder {
	b.options = append(b.options, manager.WithStpInterface(src))
	return b
}

// Logger sets the logger; logs are discarded when unset | 设置日志器；不设置则丢弃日志
func (b *Builder) Logger(l *slog.Logger) *Builder {
	b.options = append(b.options, manager.WithLogger(l))
	return b
}

// finalConfig returns the configuration Build would use, leaving b unchanged.
// finalConfig 返回 Build 将使用的配置，不修改 b。
func (b *Builder) finalConfig() *config.Config {
	cfg := b.config.Clone()
	// A customized Timeout with the default MaxRefresh renews at half of it.
	// 只改了 Timeout 而 MaxRefresh 仍是默认值时，取 Timeout 的一半。
	if cfg.Timeout != config.DefaultTimeout && cfg.MaxRefresh == config.DefaultTimeout/2 {
		cfg.MaxRefresh = cfg.Timeout / 2
	}
	return cfg
}

// Validate validates the builder configuration | 验证构建器配置
func (b *Builder) Validate() error {
	if b.storage == nil {
		return errors.New("storage is required, please call Storage() method")
	}
	return b.finalConfig().Validate()
}

// Build validates the configuration, prints the startup banner and returns the Manager.
// Build 校验配置、打印启动 Banner 并返回 Manager。
func (b *Builder) Build() (*manager.Manager, error) {
	if err := b.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", errs.ErrInvalidConfig, err)
	}

	cfg := b.finalConfig()
	if cfg.IsPrintBanner || cfg.IsLog {
		banner.PrintWithConfig(cfg)
	}

	opts := append([]manager.Option{manager.WithConfig(cfg)}, b.options...)
	return manager.New(b.storage, opts...)
}
