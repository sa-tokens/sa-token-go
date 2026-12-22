// Package keys is the single definition of the storage key layout.
// Data written by deployed applications depends on these exact strings.
//
// keys 包是存储键布局的唯一定义处。
// 线上应用已写入的数据依赖这些字符串，不能随意改动。
package keys

// Namespaces placed between the configured prefix and the identifier.
// 位于配置前缀与标识之间的命名空间。
const (
	TokenNS         = "token:"
	AccountNS       = "account:"
	DisableNS       = "disable:"
	RenewNS         = "renew:"
	SafeNS          = "safe:"
	SessionNS       = "session:"
	TokenSessionNS  = "token-session:"
	CustomSessionNS = "custom-session:"
	RefreshNS       = "refresh:"
	RefreshOfNS     = "refresh-of:"
	RefreshUsedNS   = "refresh-used:"
	RefreshChainNS  = "refresh-chain:"
	RefreshEpochNS  = "refresh-epoch:"
	RefreshGraceNS  = "refresh-grace:"
	NonceNS         = "nonce:"
	SignNonceNS     = "sign:nonce:"
	TempNS          = "temp:"
	APIKeyNS        = "apikey:"
	OAuth2CodeNS    = "oauth2:code:"
	OAuth2TokenNS   = "oauth2:token:"
	OAuth2RefreshNS = "oauth2:refresh:"
	OAuth2GrantNS   = "oauth2:grantScope:"
	OAuth2UsedNS    = "oauth2:used:"
	OAuth2UserNS    = "oauth2:user:"
	TerminalNS      = "terminal:"
	ActiveNS        = "active:"
)

// Markers that replace the record of a revoked token.
// 替换已撤销 Token 记录的状态标记。
const (
	MarkerKickout  = "KICK_OUT"
	MarkerReplaced = "BE_REPLACED"
)

// Same-token names. The namespace has no identifier.
// 服务间调用令牌的键名，这个命名空间没有标识部分。
const (
	sameTokenName     = "var:same-token"
	pastSameTokenName = "var:past-same-token"
)

// Builder builds storage keys under one prefix. The zero value uses no prefix.
// Builder 在同一个前缀下生成存储键；零值表示没有前缀。
type Builder struct {
	prefix string
}

// New returns a Builder for prefix, used verbatim | 返回以 prefix 为前缀的 Builder，前缀原样使用
func New(prefix string) Builder {
	return Builder{prefix: prefix}
}

// Of returns the key of id in an arbitrary namespace | 返回指定命名空间下 id 的键
func (b Builder) Of(namespace, id string) string {
	return b.prefix + namespace + id
}

// Pattern matches every key of a namespace | 匹配某个命名空间下的全部键
func (b Builder) Pattern(namespace string) string {
	return b.prefix + namespace + "*"
}

// Token is the key of a token's info | Token 信息键
func (b Builder) Token(token string) string {
	return b.Of(TokenNS, token)
}

// AccountPrefix is the common prefix of an account's device keys | 账号各设备键的公共前缀
func (b Builder) AccountPrefix(loginID string) string {
	return b.Of(AccountNS, loginID) + ":"
}

// Account maps a login id and device to its token | 账号与设备到 Token 的映射键
func (b Builder) Account(loginID, device string) string {
	return b.AccountPrefix(loginID) + device
}

// AccountPattern matches all device keys of an account | 匹配账号的全部设备键
func (b Builder) AccountPattern(loginID string) string {
	return b.AccountPrefix(loginID) + "*"
}

// Terminal is the set of tokens issued to an account | 账号已签发 Token 的集合键
func (b Builder) Terminal(loginID string) string {
	return b.Of(TerminalNS, loginID)
}

// Active holds the last-active time of a token, apart from its record, so that
// renewal never rewrites a record that a kickout may be replacing.
// Active 存放 Token 的最后活跃时间，与记录分开，续期因此不会重写可能正被踢下线替换的记录。
func (b Builder) Active(token string) string {
	return b.Of(ActiveNS, token)
}

// Disable is the account ban key | 账号封禁键
func (b Builder) Disable(loginID string) string {
	return b.Of(DisableNS, loginID)
}

// DisableService is the per-service ban key | 分服务封禁键
func (b Builder) DisableService(loginID, service string) string {
	return b.Of(DisableNS, service) + ":" + loginID
}

// Renew marks a recently renewed token | 续期间隔标记键
func (b Builder) Renew(token string) string {
	return b.Of(RenewNS, token)
}

// Safe is the second-level authentication key | 二级认证键
func (b Builder) Safe(token, service string) string {
	return b.Of(SafeNS, service) + ":" + token
}

// Nonce is the key of a one-time nonce | 一次性随机串键
func (b Builder) Nonce(nonce string) string {
	return b.Of(NonceNS, nonce)
}

// SignNonce records a nonce consumed by signature checks | 签名校验已用过的随机串键
func (b Builder) SignNonce(nonce string) string {
	return b.Of(SignNonceNS, nonce)
}

// Refresh is the key of a refresh token | 刷新令牌键
func (b Builder) Refresh(token string) string {
	return b.Of(RefreshNS, token)
}

// Temp is the key of a temporary token | 临时令牌键
func (b Builder) Temp(token string) string {
	return b.Of(TempNS, token)
}

// APIKey is the key of an API key record | API Key 记录键
func (b Builder) APIKey(key string) string {
	return b.Of(APIKeyNS, key)
}

// SameToken holds the current service-to-service token | 当前服务间调用令牌键
func (b Builder) SameToken() string {
	return b.prefix + sameTokenName
}

// PastSameToken holds the previous service-to-service token | 上一个服务间调用令牌键
func (b Builder) PastSameToken() string {
	return b.prefix + pastSameTokenName
}

// OAuth2Code is the key of an authorization code | 授权码键
func (b Builder) OAuth2Code(code string) string {
	return b.Of(OAuth2CodeNS, code)
}

// OAuth2Token is the key of an access token | 访问令牌键
func (b Builder) OAuth2Token(token string) string {
	return b.Of(OAuth2TokenNS, token)
}

// OAuth2Refresh is the key of an OAuth2 refresh token | OAuth2 刷新令牌键
func (b Builder) OAuth2Refresh(token string) string {
	return b.Of(OAuth2RefreshNS, token)
}

// OAuth2Grant records the scopes a user granted to a client | 用户对客户端的授权范围键
func (b Builder) OAuth2Grant(loginID, clientID string) string {
	return b.Of(OAuth2GrantNS, clientID) + ":" + loginID
}

// OAuth2Used claims an authorization code and remembers what it was exchanged for
// OAuth2Used 占用授权码，并记录它换出了哪些令牌
func (b Builder) OAuth2Used(code string) string {
	return b.Of(OAuth2UsedNS, code)
}

// OAuth2User is the set of tokens issued for a user | 账号已签发的 OAuth2 令牌集合
func (b Builder) OAuth2User(userID string) string {
	return b.Of(OAuth2UserNS, userID)
}

// RefreshOf names the refresh token bound to an access token | 访问令牌绑定的刷新令牌
func (b Builder) RefreshOf(accessToken string) string {
	return b.Of(RefreshOfNS, accessToken)
}

// RefreshUsed remembers a spent refresh token, to detect its replay | 记录已用过的刷新令牌以发现重放
func (b Builder) RefreshUsed(token string) string {
	return b.Of(RefreshUsedNS, token)
}

// RefreshChain names the live refresh token of one sign-in | 一次登录当前有效的刷新令牌
func (b Builder) RefreshChain(chain string) string {
	return b.Of(RefreshChainNS, chain)
}

// RefreshEpoch changes when an account's refresh tokens are revoked together
// 账号的刷新令牌整体撤销时改变
func (b Builder) RefreshEpoch(loginID string) string {
	return b.Of(RefreshEpochNS, loginID)
}

// RefreshDeviceEpoch is RefreshEpoch for one device | 单个设备的 RefreshEpoch
func (b Builder) RefreshDeviceEpoch(loginID, device string) string {
	return b.Of(RefreshEpochNS, loginID) + ":" + device
}

// RefreshGrace names the successor of a just-spent refresh token; it lives only
// for the reuse grace.
// RefreshGrace 记录刚用过的刷新令牌的继任者，只在宽限期内存在。
func (b Builder) RefreshGrace(token string) string {
	return b.Of(RefreshGraceNS, token)
}
