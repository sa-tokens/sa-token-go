package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// OAuth2 Authorization Code Flow Implementation
// OAuth2 授权码模式实现
//
// Flow | 流程:
// 1. RegisterClient() - Register OAuth2 client | 注册OAuth2客户端
// 2. GenerateAuthorizationCode() - User authorizes, get code | 用户授权，获取授权码
// 3. ExchangeCodeForToken() - Exchange code for access token | 用授权码换取访问令牌
// 4. ValidateAccessToken() - Validate access token | 验证访问令牌
// 5. RefreshAccessToken() - Use refresh token to get new token | 用刷新令牌获取新令牌
//
// Usage | 用法:
//   server := oauth2.NewOAuth2Server(storage)
//   server.RegisterClient(&oauth2.Client{...})
//   authCode, _ := server.GenerateAuthorizationCode(...)
//   token, _ := server.ExchangeCodeForToken(...)

// Constants for OAuth2 | OAuth2常量
const (
	DefaultCodeExpiration  = 10 * time.Minute    // Authorization code expiration | 授权码过期时间
	DefaultTokenExpiration = 2 * time.Hour       // Access token expiration | 访问令牌过期时间
	DefaultRefreshTTL      = 30 * 24 * time.Hour // Refresh token expiration | 刷新令牌过期时间

	CodeLength         = 32 // Authorization code byte length | 授权码字节长度
	AccessTokenLength  = 32 // Access token byte length | 访问令牌字节长度
	RefreshTokenLength = 32 // Refresh token byte length | 刷新令牌字节长度

	CodeKeySuffix    = keys.OAuth2CodeNS    // Code key suffix after prefix | 授权码键后缀
	TokenKeySuffix   = keys.OAuth2TokenNS   // Token key suffix after prefix | 令牌键后缀
	RefreshKeySuffix = keys.OAuth2RefreshNS // Refresh key suffix after prefix | 刷新令牌键后缀

	TokenTypeBearer = "Bearer" // Token type | 令牌类型
)

// layout builds keys without a prefix; the store adds it.
// layout 生成不带前缀的键，前缀由 store 添加。
var layout keys.Builder

// Error variables | 错误变量
var (
	ErrClientNotFound           = errs.ErrOAuth2ClientNotFound
	ErrInvalidRedirectURI       = errs.ErrOAuth2InvalidRedirectURI
	ErrInvalidClientCredentials = errs.ErrOAuth2InvalidClientCredentials
	ErrInvalidAuthCode          = errs.ErrOAuth2InvalidCode
	ErrAuthCodeUsed             = errs.ErrOAuth2CodeUsed
	ErrAuthCodeExpired          = errs.ErrOAuth2CodeExpired
	ErrClientMismatch           = errs.ErrOAuth2ClientMismatch
	ErrRedirectURIMismatch      = errs.ErrOAuth2RedirectMismatch
	ErrInvalidAccessToken       = errs.ErrOAuth2AccessTokenBad
	ErrInvalidTokenData         = errs.ErrOAuth2TokenDataMalformed
)

// GrantType OAuth2 grant type | OAuth2授权类型
type GrantType string

const (
	GrantTypeAuthorizationCode GrantType = "authorization_code" // Authorization code flow | 授权码模式
	GrantTypeRefreshToken      GrantType = "refresh_token"      // Refresh token flow | 刷新令牌模式
	GrantTypeClientCredentials GrantType = "client_credentials" // Client credentials flow | 客户端凭证模式
	GrantTypePassword          GrantType = "password"           // Password flow | 密码模式
)

// Client OAuth2 client configuration | OAuth2客户端配置
type Client struct {
	ClientID     string      // Client ID | 客户端ID
	ClientSecret string      // Client secret | 客户端密钥
	RedirectURIs []string    // Allowed redirect URIs | 允许的回调URI
	GrantTypes   []GrantType // Allowed grant types | 允许的授权类型
	Scopes       []string    // Allowed scopes | 允许的权限范围
	// Public marks a client that cannot keep a secret; it must use PKCE.
	// Public 表示无法保密的客户端，必须使用 PKCE。
	Public bool
}

// AuthorizationCode authorization code information | 授权码信息
type AuthorizationCode struct {
	Code        string   // Authorization code | 授权码
	ClientID    string   // Client ID | 客户端ID
	RedirectURI string   // Redirect URI | 回调URI
	UserID      string   // User ID | 用户ID
	Scopes      []string // Requested scopes | 请求的权限范围
	CreateTime  int64    // Creation time | 创建时间
	ExpiresIn   int64    // Expiration time in seconds | 过期时间（秒）
	Used        bool     // Whether used | 是否已使用
	// CodeChallenge is the PKCE S256 challenge the exchange must answer.
	// CodeChallenge 是换取令牌时必须应答的 PKCE S256 挑战值。
	CodeChallenge string
}

// AccessToken access token information | 访问令牌信息
type AccessToken struct {
	Token        string   // Access token | 访问令牌
	TokenType    string   // Token type (Bearer) | 令牌类型（Bearer）
	ExpiresIn    int64    // Expiration time in seconds | 过期时间（秒）
	RefreshToken string   // Refresh token | 刷新令牌
	Scopes       []string // Granted scopes | 授予的权限范围
	UserID       string   // User ID | 用户ID
	ClientID     string   // Client ID | 客户端ID
	// SubjectType says whether UserID names a user or the client itself, which a
	// resource server must tell apart.
	// SubjectType 说明 UserID 指的是用户还是客户端本身，资源服务器必须区分两者。
	SubjectType string
}

// Values of AccessToken.SubjectType | AccessToken.SubjectType 的取值
const (
	SubjectUser   = "user"
	SubjectClient = "client"
)

// OAuth2Server OAuth2 authorization server | OAuth2授权服务器
type OAuth2Server struct {
	store           *store.Store // adds the key prefix | 负责添加键前缀
	clients         map[string]*Client
	clientsMu       sync.RWMutex  // Clients map lock | 客户端映射锁
	codeExpiration  time.Duration // Authorization code expiration (10min) | 授权码过期时间（10分钟）
	tokenExpiration time.Duration // Access token expiration (2h) | 访问令牌过期时间（2小时）
	accountCheck    AccountCheck  // May the user hold tokens | 账号是否允许持有令牌
}

// NewOAuth2Server Creates a new OAuth2 server | 创建新的OAuth2服务器
// prefix: Redis key namespace (e.g. "satoken:" or "" for bare keys) | 键前缀（如 "satoken:" 或空前缀）
func NewOAuth2Server(storage adapter.Storage, prefix string) *OAuth2Server {
	return &OAuth2Server{
		store:           store.New(storage, prefix),
		clients:         make(map[string]*Client),
		codeExpiration:  DefaultCodeExpiration,
		tokenExpiration: DefaultTokenExpiration,
	}
}

// RegisterClient Registers an OAuth2 client | 注册OAuth2客户端
func (s *OAuth2Server) RegisterClient(client *Client) error {
	if client == nil || client.ClientID == "" {
		return errors.New("invalid client: clientID is required")
	}

	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()

	s.clients[client.ClientID] = client
	return nil
}

// UnregisterClient Unregisters an OAuth2 client | 注销OAuth2客户端
func (s *OAuth2Server) UnregisterClient(clientID string) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()

	delete(s.clients, clientID)
}

// GetClient Gets client by ID | 根据ID获取客户端
func (s *OAuth2Server) GetClient(clientID string) (*Client, error) {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()

	client, exists := s.clients[clientID]
	if !exists {
		return nil, ErrClientNotFound
	}
	return client, nil
}

// GenerateAuthorizationCode Generates authorization code | 生成授权码
func (s *OAuth2Server) GenerateAuthorizationCode(ctx context.Context, clientID, redirectURI, userID string, scopes []string) (*AuthorizationCode, error) {
	return s.GenerateAuthorizationCodeWithPKCE(ctx, clientID, redirectURI, userID, scopes, "")
}

// GenerateAuthorizationCodeWithPKCE is GenerateAuthorizationCode bound to an S256
// code_challenge, which a public client must give.
// GenerateAuthorizationCodeWithPKCE 生成绑定 S256 code_challenge 的授权码；公开客户端必须提供。
func (s *OAuth2Server) GenerateAuthorizationCodeWithPKCE(ctx context.Context, clientID, redirectURI, userID string, scopes []string, codeChallenge string) (*AuthorizationCode, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	if userID == "" {
		return nil, errors.New("userID cannot be empty")
	}

	client, err := s.GetClient(clientID)
	if err != nil {
		return nil, err
	}

	// Validate redirect URI | 验证回调URI
	if !s.isValidRedirectURI(client, redirectURI) {
		return nil, ErrInvalidRedirectURI
	}

	if client.Public && codeChallenge == "" {
		return nil, errs.ErrOAuth2ParamMissing("code_challenge")
	}

	// Generate code | 生成授权码
	codeBytes := make([]byte, CodeLength)
	if _, err := rand.Read(codeBytes); err != nil {
		return nil, fmt.Errorf("failed to generate authorization code: %w", err)
	}
	code := hex.EncodeToString(codeBytes)

	authCode := &AuthorizationCode{
		Code:        code,
		ClientID:    clientID,
		RedirectURI: redirectURI,
		UserID:      userID,
		Scopes:      scopes,
		CreateTime:  time.Now().Unix(),
		ExpiresIn:   int64(s.codeExpiration.Seconds()),
		Used:        false,

		CodeChallenge: codeChallenge,
	}

	key := s.getCodeKey(code)
	if err := store.SetJSON(ctx, s.store, key, authCode, s.codeExpiration); err != nil {
		return nil, fmt.Errorf("failed to store authorization code: %w", err)
	}

	return authCode, nil
}

// isValidRedirectURI Checks if redirect URI is valid for client | 检查回调URI是否有效
func (s *OAuth2Server) isValidRedirectURI(client *Client, redirectURI string) bool {
	return slices.Contains(client.RedirectURIs, redirectURI)
}

// ExchangeCodeForToken Exchanges authorization code for access token | 用授权码换取访问令牌
func (s *OAuth2Server) ExchangeCodeForToken(ctx context.Context, code, clientID, clientSecret, redirectURI string) (*AccessToken, error) {
	return s.ExchangeCodeWithVerifier(ctx, code, clientID, clientSecret, redirectURI, "")
}

// ExchangeCodeWithVerifier is ExchangeCodeForToken answering a PKCE challenge.
// ExchangeCodeWithVerifier 是带 PKCE code_verifier 的换取。
func (s *OAuth2Server) ExchangeCodeWithVerifier(ctx context.Context, code, clientID, clientSecret, redirectURI, codeVerifier string) (*AccessToken, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	// Verify client credentials | 验证客户端凭证
	client, err := s.GetClient(clientID)
	if err != nil {
		return nil, err
	}

	if !secretMatches(client.Public, client.ClientSecret, clientSecret) {
		return nil, ErrInvalidClientCredentials
	}

	// Get authorization code | 获取授权码
	key := s.getCodeKey(code)
	authCode, err := read[AuthorizationCode](ctx, s.store, key)
	if errors.Is(err, errMalformed) {
		return nil, errors.New("invalid code data")
	}
	if err != nil {
		return nil, ErrInvalidAuthCode
	}

	// Validate authorization code | 验证授权码
	if authCode.ClientID != clientID {
		return nil, ErrClientMismatch
	}

	usedKey := layout.OAuth2Used(code)
	if authCode.Used {
		return nil, s.replayedCode(ctx, usedKey)
	}

	if authCode.RedirectURI != redirectURI {
		return nil, ErrRedirectURIMismatch
	}

	if time.Now().Unix() > authCode.CreateTime+authCode.ExpiresIn {
		// The code is refused either way and expires on its own | 授权码无论如何被拒绝，且会自行过期
		_ = s.store.Delete(ctx, key)
		return nil, ErrAuthCodeExpired
	}

	if !verifierMatches(authCode.CodeChallenge, codeVerifier) {
		return nil, errs.ErrOAuth2InvalidCodeVerifier
	}

	// Claiming is atomic, so of several concurrent exchanges only one proceeds.
	// 占用是原子操作，并发换取只有一个能继续。
	claimed, err := s.store.SetNX(ctx, usedKey, "", s.codeExpiration)
	if err != nil {
		return nil, err
	}
	if !claimed {
		return nil, ErrAuthCodeUsed
	}

	// Mark code as used | 标记为已使用
	authCode.Used = true
	if err := store.SetJSON(ctx, s.store, key, authCode, s.codeExpiration); err != nil {
		return nil, err
	}

	token, err := s.generateAccessToken(ctx, authCode.UserID, authCode.ClientID, authCode.Scopes)
	if err != nil {
		return nil, err
	}
	// Remembered so that a replay of the code can revoke them.
	// 记录下来，授权码被重放时据此撤销。
	if err := store.SetJSON(ctx, s.store, usedKey, token, s.codeExpiration); err != nil {
		return nil, err
	}
	return token, nil
}

// replayedCode revokes what the code was exchanged for: whoever replays it may
// be the thief, or the first exchange may have been.
// replayedCode 撤销该授权码换出的令牌：重放者可能是窃取者，首次换取的也可能是。
func (s *OAuth2Server) replayedCode(ctx context.Context, usedKey string) error {
	token, err := read[AccessToken](ctx, s.store, usedKey)
	switch {
	case errors.Is(err, adapter.ErrNotFound), errors.Is(err, errMalformed):
		return ErrAuthCodeUsed
	case err != nil:
		return err
	}
	if err := s.remove(ctx, token); err != nil {
		return err
	}
	return ErrAuthCodeUsed
}

// generateAccessToken Generates access token and refresh token | 生成访问令牌和刷新令牌
func (s *OAuth2Server) generateAccessToken(ctx context.Context, userID, clientID string, scopes []string) (*AccessToken, error) {
	if err := s.checkAccount(ctx, SubjectUser, userID); err != nil {
		return nil, err
	}

	// Generate access token | 生成访问令牌
	tokenBytes := make([]byte, AccessTokenLength)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}
	accessToken := hex.EncodeToString(tokenBytes)

	// Generate refresh token | 生成刷新令牌
	refreshBytes := make([]byte, RefreshTokenLength)
	if _, err := rand.Read(refreshBytes); err != nil {
		return nil, fmt.Errorf("failed to generate refresh token: %w", err)
	}
	refreshToken := hex.EncodeToString(refreshBytes)

	token := &AccessToken{
		Token:        accessToken,
		TokenType:    TokenTypeBearer,
		ExpiresIn:    int64(s.tokenExpiration.Seconds()),
		RefreshToken: refreshToken,
		Scopes:       scopes,
		UserID:       userID,
		ClientID:     clientID,
		SubjectType:  SubjectUser,
	}

	tokenKey := s.getTokenKey(accessToken)
	refreshKey := s.getRefreshKey(refreshToken)

	// Store access token | 存储访问令牌
	if err := store.SetJSON(ctx, s.store, tokenKey, token, s.tokenExpiration); err != nil {
		return nil, fmt.Errorf("failed to store access token: %w", err)
	}

	// Store refresh token | 存储刷新令牌
	if err := store.SetJSON(ctx, s.store, refreshKey, token, DefaultRefreshTTL); err != nil {
		return nil, fmt.Errorf("failed to store refresh token: %w", err)
	}

	if err := s.index(ctx, token); err != nil {
		return nil, fmt.Errorf("failed to index token: %w", err)
	}

	return token, nil
}

// ValidateAccessToken Validates access token | 验证访问令牌
func (s *OAuth2Server) ValidateAccessToken(ctx context.Context, tokenString string) (*AccessToken, error) {
	if tokenString == "" {
		return nil, ErrInvalidAccessToken
	}

	key := s.getTokenKey(tokenString)
	token, err := read[AccessToken](ctx, s.store, key)
	if errors.Is(err, errMalformed) {
		return nil, ErrInvalidTokenData
	}
	if err != nil {
		return nil, ErrInvalidAccessToken
	}
	if err := s.checkAccount(ctx, token.SubjectType, token.UserID); err != nil {
		return nil, err
	}

	return token, nil
}

// RefreshAccessToken Refreshes access token using refresh token | 使用刷新令牌刷新访问令牌
func (s *OAuth2Server) RefreshAccessToken(ctx context.Context, refreshToken, clientID, clientSecret string) (*AccessToken, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	// Verify client credentials | 验证客户端凭证
	client, err := s.GetClient(clientID)
	if err != nil {
		return nil, err
	}

	if !secretMatches(client.Public, client.ClientSecret, clientSecret) {
		return nil, ErrInvalidClientCredentials
	}

	// Get refresh token | 获取刷新令牌
	key := s.getRefreshKey(refreshToken)
	oldToken, err := read[AccessToken](ctx, s.store, key)
	if errors.Is(err, errMalformed) {
		return nil, errors.New("invalid refresh token data")
	}
	if err != nil {
		return nil, errors.New("invalid refresh token")
	}

	if oldToken.ClientID != clientID {
		return nil, ErrClientMismatch
	}

	// The refresh token is taken atomically: it works once, and a new one is issued.
	// 刷新令牌原子地取走：只能用一次，随后签发新的。
	switch _, err := s.store.GetDel(ctx, key); {
	case errors.Is(err, adapter.ErrNotFound):
		return nil, errors.New("invalid refresh token")
	case err != nil:
		return nil, err
	}

	// Delete old access token | 删除旧的访问令牌
	oldTokenKey := s.getTokenKey(oldToken.Token)
	if err := s.store.Delete(ctx, oldTokenKey); err != nil {
		return nil, err
	}

	return s.generateAccessToken(ctx, oldToken.UserID, oldToken.ClientID, oldToken.Scopes)
}

// RevokeToken revokes a token pair given either half. Requests coming from a
// client go through RevokeClientToken.
// RevokeToken 按任一部分撤销令牌对。来自客户端的请求应走 RevokeClientToken。
func (s *OAuth2Server) RevokeToken(ctx context.Context, tokenString string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if tokenString == "" {
		return nil
	}

	token, err := s.lookup(ctx, tokenString)
	if errors.Is(err, errMalformed) {
		return s.store.Delete(ctx, s.getTokenKey(tokenString), s.getRefreshKey(tokenString))
	}
	if err != nil {
		return err
	}
	return s.remove(ctx, token)
}

// errMalformed marks a stored value that cannot be decoded.
// errMalformed 表示存储的值无法解码。
var errMalformed = errors.New("malformed stored value")

// read loads the JSON value at key. It returns errMalformed for a value that
// cannot be decoded and the store's error otherwise.
// read 读取并解码 key 处的 JSON。无法解码返回 errMalformed，否则返回 store 的错误。
func read[T any](ctx context.Context, st *store.Store, key string) (*T, error) {
	raw, err := st.Get(ctx, key)
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, errMalformed
	}
	if err != nil {
		return nil, err
	}

	out := new(T)
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		return nil, errMalformed
	}
	return out, nil
}

// ============ Helper Methods | 辅助方法 ============

// getCodeKey Gets storage key for authorization code | 获取授权码的存储键
func (s *OAuth2Server) getCodeKey(code string) string {
	return layout.OAuth2Code(code)
}

// getTokenKey Gets storage key for access token | 获取访问令牌的存储键
func (s *OAuth2Server) getTokenKey(token string) string {
	return layout.OAuth2Token(token)
}

// getRefreshKey Gets storage key for refresh token | 获取刷新令牌的存储键
func (s *OAuth2Server) getRefreshKey(refreshToken string) string {
	return layout.OAuth2Refresh(refreshToken)
}

// IssueAccessToken implements granttype.ServerLike | 颁发 access_token（ServerLike）
func (s *OAuth2Server) IssueAccessToken(ctx context.Context, userID, clientID string, scopes []string) (any, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	return s.generateAccessToken(ctx, userID, clientID, scopes)
}

// IssueClientToken implements granttype.ServerLike: the client is the subject.
// As RFC 6749 section 4.4.3 advises, no refresh token is issued.
// IssueClientToken 实现 ServerLike：主体是客户端本身。按 RFC 6749 4.4.3 的建议不签发刷新令牌。
func (s *OAuth2Server) IssueClientToken(ctx context.Context, clientID string, scopes []string) (any, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	tokenBytes := make([]byte, AccessTokenLength)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("failed to generate access token: %w", err)
	}
	token := &AccessToken{
		Token:       hex.EncodeToString(tokenBytes),
		TokenType:   TokenTypeBearer,
		ExpiresIn:   int64(s.tokenExpiration.Seconds()),
		Scopes:      scopes,
		UserID:      clientID,
		ClientID:    clientID,
		SubjectType: SubjectClient,
	}
	if err := store.SetJSON(ctx, s.store, s.getTokenKey(token.Token), token, s.tokenExpiration); err != nil {
		return nil, fmt.Errorf("failed to store access token: %w", err)
	}
	return token, nil
}

// IssueRefreshToken implements granttype.ServerLike | 刷新令牌（ServerLike）
func (s *OAuth2Server) IssueRefreshToken(ctx context.Context, refreshToken, clientID, clientSecret string) (any, error) {
	return s.RefreshAccessToken(ctx, refreshToken, clientID, clientSecret)
}

// ConsumeAuthorizationCode implements granttype.ServerLike | 消费授权码换 token（ServerLike）
func (s *OAuth2Server) ConsumeAuthorizationCode(ctx context.Context, code, clientID, clientSecret, redirectURI, codeVerifier string) (any, error) {
	return s.ExchangeCodeWithVerifier(ctx, code, clientID, clientSecret, redirectURI, codeVerifier)
}
