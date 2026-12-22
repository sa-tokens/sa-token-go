// Package errs holds sentinel errors for subpackages that must not import the root core package
// (avoids import cycle: core/satoken → manager → core).
// Package errs 存放哨兵错误，供不能导入根 core 的子包使用（避免 core/satoken → manager → core 循环依赖）
package errs

import (
	"errors"
	"fmt"
)

// Authentication | 认证
var (
	ErrNotLogin       = errors.New("authentication required: user not logged in")
	ErrTokenInvalid   = errors.New("invalid token: the token is malformed or corrupted")
	ErrTokenExpired   = errors.New("token expired: please login again to get a new token")
	ErrInvalidLoginID = errors.New("invalid login ID: the login identifier cannot be empty")
	ErrInvalidDevice  = errors.New("invalid device: the device identifier is not valid")
	// ErrInvalidService marks a service tag unusable in a storage key | service 标识不能用作存储键片段
	ErrInvalidService = errors.New("invalid service: the service identifier is not valid")

	// ErrTokenNoPrefix 配置了 TokenPrefix，但提交的 token 未携带正确前缀
	// 对齐 Java Sa-Token NotLoginException.NO_PREFIX（CODE_11017）
	ErrTokenNoPrefix = errors.New("token prefix mismatch: the submitted token does not carry the required prefix")
)

// Authorization | 授权
var (
	ErrPermissionDenied = errors.New("permission denied: you don't have the required permission")
	ErrRoleDenied       = errors.New("role denied: you don't have the required role")
)

// Account | 账号
var (
	ErrAccountDisabled = errors.New("account disabled: this account has been temporarily or permanently disabled")
	ErrAccountNotFound = errors.New("account not found: no account associated with this identifier")
)

// Session / token state | 会话与 Token
var (
	ErrSessionNotFound    = errors.New("session not found: the session may have expired or been deleted")
	ErrInvalidSessionData = errors.New("invalid session data: stored payload is malformed")
	ErrKickedOut          = errors.New("kicked out: this session has been forcibly terminated")
	ErrTokenReplaced      = errors.New("token replaced: this session has been overrun by a newer login")
	// ErrTokenLoginIDMismatch reports a token presented for another account.
	// ErrTokenLoginIDMismatch 表示 Token 被用于别的账号。
	ErrTokenLoginIDMismatch = errors.New("token does not belong to this login ID")
	ErrActiveTimeout        = errors.New("session inactive: the session has exceeded the inactivity timeout")
	ErrMaxLoginCount        = errors.New("max login limit: maximum number of concurrent logins reached")

	ErrTokenSessionTokenEmpty   = errors.New("token-session lookup failed: token is empty")
	ErrTokenSessionInvalidToken = errors.New("token-session lookup failed: token is invalid")

	ErrInvalidTokenData    = errors.New("invalid token data: stored payload is malformed")
	ErrTokenNotFound       = errors.New("token not found: no token associated with this account/device")
	ErrInvalidValueType    = errors.New("invalid value type: storage returned unexpected type")
	ErrFeatureNotSupported = errors.New("feature not supported in current version")
)

// Path | 路径
var (
	ErrPathAuthRequired = errors.New("path authentication required: this path requires authentication")
	ErrPathNotAllowed   = errors.New("path not allowed: access to this path is forbidden")
)

// Search | 搜索
var (
	// ErrSearchWindow refuses a search whose start+size is too large to hold in memory.
	// ErrSearchWindow 拒绝 start+size 过大、无法在内存中保存的搜索。
	ErrSearchWindow = errors.New("search window too large: narrow the keyword or lower start and size")
)

// Safe-auth | 二级认证
var (
	ErrSafeTimeInvalid   = errors.New("safe time must be greater than zero")
	ErrNotPassedSafeAuth = errors.New("second-level authentication required")
)

// Tiered disable | 分级封禁
var (
	ErrLoginIDEmpty         = errors.New("loginID cannot be empty")
	ErrInvalidDisableLevel  = errors.New("invalid disable level: must be greater than or equal to 1")
	ErrDisableLevelExceeded = errors.New("account is disabled at the required level")
	ErrDisableServiceEmpty  = errors.New("service list cannot be empty for untie")
)

// OAuth2
var (
	ErrOAuth2InvalidClientID       = errors.New("invalid client_id")
	ErrOAuth2InvalidClientSecret   = errors.New("invalid client_secret")
	ErrOAuth2InvalidRedirectURI    = errors.New("invalid redirect_uri")
	ErrOAuth2RedirectURIContainsAt = errors.New("redirect_uri must not contain '@' character")
	ErrOAuth2IllegalRedirectURI    = errors.New("illegal redirect_uri: not in allow list")
	ErrOAuth2ScopeNotContracted    = errors.New("client has not contracted the requested scope")
	ErrOAuth2InvalidGrantType      = errors.New("invalid grant_type")
	ErrOAuth2InvalidResponseType   = errors.New("invalid response_type")
	ErrOAuth2InvalidCode           = errors.New("invalid authorization code")
	ErrOAuth2CodeUsed              = errors.New("authorization code already used")
	ErrOAuth2CodeExpired           = errors.New("authorization code expired")
	ErrOAuth2RedirectMismatch      = errors.New("redirect_uri mismatch")
	ErrOAuth2ClientMismatch        = errors.New("client mismatch")
	ErrOAuth2InvalidAccessToken    = errors.New("invalid access_token")
	ErrOAuth2InvalidRefreshToken   = errors.New("invalid refresh_token")
	ErrOAuth2InvalidUserCredential = errors.New("invalid user credential")
	ErrOAuth2GrantTypeNotAllowed   = errors.New("grant_type not allowed for this client")
	ErrOAuth2RequiredParamMissing  = errors.New("required parameter is missing")
	// ErrOAuth2MethodNotAllowed refuses a state-changing request sent with a safe method | 改变状态的请求使用了只读方法
	ErrOAuth2MethodNotAllowed = errors.New("request method not allowed")
	// ErrOAuth2InvalidCodeVerifier refuses a PKCE exchange whose verifier does not match | PKCE 校验失败
	ErrOAuth2InvalidCodeVerifier = errors.New("invalid code_verifier")
)

// SSO
var (
	ErrSsoInvalidTicket        = errors.New("invalid ticket")
	ErrSsoTicketClientMismatch = errors.New("ticket does not belong to the specified client")
	ErrSsoInvalidRedirect      = errors.New("invalid sso redirect url")
	ErrSsoCallbackFailed       = errors.New("sso single-logout callback failed")
	ErrSsoSignatureInvalid     = errors.New("sso signature verification failed")
	ErrSsoServerUnreachable    = errors.New("sso server is unreachable")
	ErrSsoClientNotRegistered  = errors.New("sso client is not registered")
)

// API Key
var (
	ErrApiKeyNotFound = errors.New("api key not found")
	ErrApiKeyExpired  = errors.New("api key expired")
	ErrApiKeyDisabled = errors.New("api key disabled")
)

// Signature
var (
	ErrSignatureInvalid = errors.New("signature invalid")
	ErrSignatureExpired = errors.New("signature expired: timestamp too old")
	ErrNonceAlreadyUsed = errors.New("nonce already used: replay detected")
)

// Temp Token
var (
	ErrTempTokenNotFound = errors.New("temp token not found")
	ErrTempTokenExpired  = errors.New("temp token expired")
	ErrTempTokenUsed     = errors.New("temp token already used")
)

// Same-Token | 服务间调用令牌
var (
	ErrSameTokenInvalid = errors.New("same-token invalid: service-to-service authentication failed")
)

// System | 系统
var (
	// ErrKeyNotFound is how a storage driver reports a missing key | 存储驱动用它表示键不存在
	ErrKeyNotFound        = errors.New("key not found")
	ErrStorageUnavailable = errors.New("storage unavailable: unable to connect to storage backend")
	ErrInvalidConfig      = errors.New("invalid configuration")
)

// Sentinels of single packages | 各子包使用的哨兵
var (
	ErrNotInitialized                 = errors.New("sa-token manager is not initialized")
	ErrRefreshTokenInvalid            = errors.New("invalid refresh token")
	ErrRefreshTokenExpired            = errors.New("refresh token expired")
	ErrInvalidRefreshData             = errors.New("invalid refresh token data")
	ErrInvalidNonce                   = errors.New("invalid or expired nonce")
	ErrUnexpectedSigningMethod        = errors.New("unexpected signing method")
	ErrOAuth2ClientNotFound           = errors.New("client not found")
	ErrOAuth2InvalidClientCredentials = errors.New("invalid client credentials")
)

// Narrower forms of a sentinel above: they keep the text a package already
// returned and also match the general one with errors.Is.
// 上面哨兵的细分形式：保留子包原有的错误文本，errors.Is 同时匹配通用哨兵。
var (
	ErrJWTInvalid               error = &kind{"invalid token", ErrTokenInvalid}
	ErrOAuth2AccessTokenBad     error = &kind{"invalid access token", ErrOAuth2InvalidAccessToken}
	ErrOAuth2TokenDataMalformed error = &kind{"invalid token data", ErrInvalidTokenData}
)

type kind struct {
	text    string
	general error
}

func (k *kind) Error() string { return k.text }

func (k *kind) Unwrap() error { return k.general }

// --- Wrapped helpers (fmt lives here so manager avoids ad-hoc strings) | 包装错误辅助函数 ---

// ErrTokenNotFoundForLogin token missing for account/device | 账号下无 token
func ErrTokenNotFoundForLogin(loginID string) error {
	return fmt.Errorf("%w: loginId=%s", ErrTokenNotFound, loginID)
}

// ErrInvalidStorageValueType unexpected type at storage key | 存储值类型异常
func ErrInvalidStorageValueType(key string) error {
	return fmt.Errorf("%w: key=%s", ErrInvalidValueType, key)
}

// ErrFeatureNotSupportedNamed unsupported feature | 功能不支持
func ErrFeatureNotSupportedNamed(feature string) error {
	return fmt.Errorf("%w: %s", ErrFeatureNotSupported, feature)
}

// ErrKickedOutWithToken kicked out marker with token context | 踢下线
func ErrKickedOutWithToken(_ string) error {
	// The token stays out of the message, which reaches logs and responses.
	// 错误信息会进入日志和响应，因此不带 Token。
	return ErrKickedOut
}

// ErrTokenReplacedWithToken replaced marker with token context | 顶号下线
func ErrTokenReplacedWithToken(_ string) error {
	// The token stays out of the message, which reaches logs and responses.
	// 错误信息会进入日志和响应，因此不带 Token。
	return ErrTokenReplaced
}

// ErrActiveTimeoutWithToken active timeout with token | 活跃超时
func ErrActiveTimeoutWithToken(_ string) error {
	// The token stays out of the message, which reaches logs and responses.
	// 错误信息会进入日志和响应，因此不带 Token。
	return ErrActiveTimeout
}

// ErrNotPassedSafeAuthWithService second-level auth not passed | 二级认证未通过
func ErrNotPassedSafeAuthWithService(service string) error {
	return fmt.Errorf("%w: service=%s", ErrNotPassedSafeAuth, service)
}

// ErrDisableLevelExceededWithContext tiered disable hit | 分级封禁触发
func ErrDisableLevelExceededWithContext(loginID, service string, level int) error {
	return fmt.Errorf("%w: loginId=%s service=%s level=%d", ErrDisableLevelExceeded, loginID, service, level)
}

// ErrMarshalTokenInfo marshal failure | TokenInfo 序列化失败
func ErrMarshalTokenInfo(cause error) error {
	return fmt.Errorf("%w: %v", ErrInvalidTokenData, cause)
}

// ErrMarshalSession marshal failure | Session 序列化失败
func ErrMarshalSession(cause error) error {
	return fmt.Errorf("%w: %v", ErrInvalidSessionData, cause)
}

// ErrStorageWrap wraps storage failures | 存储失败包装
func ErrStorageWrap(cause error) error {
	return fmt.Errorf("%w: %v", ErrStorageUnavailable, cause)
}

// ErrInvalidTokenDataWrap wraps decode failures | Token 数据解析失败
func ErrInvalidTokenDataWrap(cause error) error {
	return fmt.Errorf("%w: %v", ErrInvalidTokenData, cause)
}

// ErrOAuth2ParamMissing required OAuth2 parameter missing | OAuth2 缺少必填参数
func ErrOAuth2ParamMissing(param string) error {
	return fmt.Errorf("%w: %s", ErrOAuth2RequiredParamMissing, param)
}
