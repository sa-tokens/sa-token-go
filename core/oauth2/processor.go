package oauth2

import (
	"context"
	"strings"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/oauth2/granttype"
)

// APIPaths configurable OAuth2 HTTP paths | OAuth2 路由路径
type APIPaths struct {
	Authorize   string
	Token       string
	Refresh     string
	Revoke      string
	DoLogin     string
	DoConfirm   string
	ClientToken string
}

// ManagerLike Processor 所需 Manager 能力
// 增加 GetConfig，以便在本包内联与 ReadTokenFromRequest 等价的读取逻辑
// 注意：不得 import core/context（manager → oauth2 → context → manager 会形成循环依赖）
type ManagerLike interface {
	GetLoginID(ctx context.Context, token string) (string, error)
	IsLogin(ctx context.Context, token string) bool
	Login(ctx context.Context, loginID string, device ...string) (string, error)
	CutTokenPrefix(raw string) string
	GetTokenName() string
	GetConfig() *config.Config
}

// OAuth2ServerProcessor routes OAuth2 HTTP endpoints | OAuth2 路由处理器
type OAuth2ServerProcessor struct {
	template *OAuth2Template
	server   *OAuth2Server
	manager  ManagerLike
	paths    APIPaths
	grants   *granttype.Registry
	userAuth UserCredentialChecker
	implicit bool // response_type=token allowed | 是否允许隐式模式
}

// AllowImplicit enables response_type=token, which puts the access token in a
// URL and is off by default.
// AllowImplicit 启用 response_type=token；该模式把访问令牌放进 URL，默认关闭。
func (p *OAuth2ServerProcessor) AllowImplicit() *OAuth2ServerProcessor {
	p.implicit = true
	return p
}

// NewOAuth2ServerProcessor constructs processor. With a nil registry the
// password grant is not offered; register granttype.PasswordHandler to use it.
// NewOAuth2ServerProcessor 构造处理器。registry 为 nil 时不提供密码模式，需要时自行注册
// granttype.PasswordHandler。
func NewOAuth2ServerProcessor(tpl *OAuth2Template, srv *OAuth2Server, mgr ManagerLike, paths APIPaths, grants *granttype.Registry, userAuth UserCredentialChecker) *OAuth2ServerProcessor {
	if grants == nil {
		grants = granttype.NewRegistry()
		grants.Register(granttype.AuthorizationCodeHandler{})
		grants.Register(granttype.ClientCredentialsHandler{})
		grants.Register(granttype.RefreshTokenHandler{})
	}
	return &OAuth2ServerProcessor{
		template: tpl,
		server:   srv,
		manager:  mgr,
		paths:    paths,
		grants:   grants,
		userAuth: userAuth,
	}
}

// Dispatch handles a request; returns handled, payload, err | 分发请求
func (p *OAuth2ServerProcessor) Dispatch(rc adapter.RequestContext) (bool, any, error) {
	if rc == nil {
		return false, nil, nil
	}
	path := rc.GetPath()
	switch path {
	case p.paths.Authorize:
		v, err := p.authorize(rc)
		return true, v, err
	case p.paths.Token:
		v, err := p.token(rc)
		return true, v, err
	case p.paths.Refresh:
		v, err := p.refresh(rc)
		return true, v, err
	case p.paths.Revoke:
		v, err := p.revoke(rc)
		return true, v, err
	case p.paths.DoLogin:
		v, err := p.doLogin(rc)
		return true, v, err
	case p.paths.DoConfirm:
		v, err := p.doConfirm(rc)
		return true, v, err
	case p.paths.ClientToken:
		v, err := p.clientToken(rc)
		return true, v, err
	}
	return false, nil, nil
}

// readToken 从请求中读取主会话 Token
// 与 core/context.ReadTokenFromRequest 语义对齐（Header → Cookie → Query + Bearer 兜底 + CutTokenPrefix）
// 因 oauth2 被 manager 引用，不可 import context，故在此内联同等逻辑
func (p *OAuth2ServerProcessor) readToken(rc adapter.TokenSource) string {
	if p.manager == nil || rc == nil {
		return ""
	}
	mgr := p.manager
	cfg := mgr.GetConfig()
	// 与 context.ResolveTokenName 一致：有 TokenName 用配置，否则回退 Authorization
	name := "Authorization"
	if cfg != nil && strings.TrimSpace(cfg.TokenName) != "" {
		name = cfg.TokenName
	}

	readHeader := cfg == nil || cfg.IsReadHeader
	readCookie := cfg == nil || cfg.IsReadCookie

	// 1) Header
	if readHeader {
		if v := strings.TrimSpace(rc.GetHeader(name)); v != "" {
			if strings.EqualFold(name, "Authorization") {
				if t := extractBearerToken(v); t != "" {
					return mgr.CutTokenPrefix(t)
				}
			}
			return mgr.CutTokenPrefix(v)
		}
		if !strings.EqualFold(name, "Authorization") {
			if auth := strings.TrimSpace(rc.GetHeader("Authorization")); auth != "" {
				if t := extractBearerToken(auth); t != "" {
					return mgr.CutTokenPrefix(t)
				}
			}
		}
	}

	// 2) Cookie：开启 CookieAutoFillPrefix 时先拼 TokenPrefix 再裁剪
	if readCookie {
		if v := strings.TrimSpace(rc.GetCookie(name)); v != "" {
			if cfg != nil && cfg.CookieAutoFillPrefix && cfg.TokenPrefix != "" {
				v = cfg.TokenPrefix + v
			}
			return mgr.CutTokenPrefix(v)
		}
	}

	// 3) Query，默认关闭 | off by default
	if cfg != nil && cfg.IsReadQuery {
		if v := strings.TrimSpace(rc.GetQuery(name)); v != "" {
			return mgr.CutTokenPrefix(v)
		}
	}
	return ""
}

// extractBearerToken 从 Authorization 头提取 Bearer token（大小写不敏感）
func extractBearerToken(auth string) string {
	auth = strings.TrimSpace(auth)
	if auth == "" {
		return ""
	}
	const bearerPrefix = "Bearer "
	if len(auth) > 7 && strings.EqualFold(auth[:7], bearerPrefix) {
		return strings.TrimSpace(auth[7:])
	}
	return auth
}

func (p *OAuth2ServerProcessor) authorize(rc adapter.RequestContext) (any, error) {
	respType := firstNonEmptyParam(rc, "response_type")
	clientID := firstNonEmptyParam(rc, "client_id")
	redirectURI := firstNonEmptyParam(rc, "redirect_uri")
	rawScope := firstNonEmptyParam(rc, "scope")
	state := firstNonEmptyParam(rc, "state")
	if respType != "code" && (respType != "token" || !p.implicit) {
		return nil, errs.ErrOAuth2InvalidResponseType
	}
	if clientID == "" {
		return nil, errs.ErrOAuth2ParamMissing("client_id")
	}
	if err := p.template.CheckRedirectURI(clientID, redirectURI); err != nil {
		return nil, err
	}
	codeChallenge := firstNonEmptyParam(rc, "code_challenge")
	// Only S256: "plain" would send the verifier itself | 只支持 S256，"plain" 等于直接发送 verifier
	if method := firstNonEmptyParam(rc, "code_challenge_method"); codeChallenge != "" && method != "S256" {
		return nil, errs.ErrOAuth2ParamMissing("code_challenge_method=S256")
	}
	scopes := ParseScopes(rawScope)
	if len(scopes) > 0 {
		if err := p.template.CheckContractScope(clientID, scopes); err != nil {
			return nil, err
		}
	}
	if p.manager == nil {
		return nil, errs.ErrNotLogin
	}
	tokenValue := p.readToken(rc)
	loginID, err := p.manager.GetLoginID(rc.Context(), tokenValue)
	if err != nil {
		return nil, errs.ErrNotLogin
	}
	if p.template.IsNeedCarefulConfirm(rc.Context(), loginID, clientID, scopes) {
		return map[string]any{
			"need_confirm": true,
			"client_id":    clientID,
			"scope":        scopes,
			"redirect_uri": redirectURI,
			"state":        state,
		}, nil
	}
	if err := p.template.SaveGrantScope(rc.Context(), loginID, clientID, scopes); err != nil {
		return nil, err
	}
	switch respType {
	case "code":
		ac, err := p.server.GenerateAuthorizationCodeWithPKCE(rc.Context(), clientID, redirectURI, loginID, scopes, codeChallenge)
		if err != nil {
			return nil, err
		}
		return map[string]any{"redirect": redirectURI, "code": ac.Code, "state": state}, nil
	default:
		tk, err := p.server.IssueAccessToken(rc.Context(), loginID, clientID, scopes)
		if err != nil {
			return nil, err
		}
		return tk, nil
	}
}

func (p *OAuth2ServerProcessor) token(rc adapter.RequestContext) (any, error) {
	grant := rc.GetPostForm("grant_type")
	if grant == "" {
		return nil, errs.ErrOAuth2ParamMissing("grant_type")
	}
	h := p.grants.Get(grant)
	if h == nil {
		return nil, errs.ErrOAuth2InvalidGrantType
	}
	deps := granttype.Deps{
		Server:   p.server,
		Template: p.template,
		UserAuth: p.userAuth,
	}
	r, err := h.Authorize(rc, deps)
	if err != nil {
		return nil, err
	}
	return r.Data, nil
}

func (p *OAuth2ServerProcessor) refresh(rc adapter.RequestContext) (any, error) {
	h := p.grants.Get("refresh_token")
	if h == nil {
		return nil, errs.ErrOAuth2InvalidGrantType
	}
	r, err := h.Authorize(rc, granttype.Deps{Server: p.server, Template: p.template})
	if err != nil {
		return nil, err
	}
	return r.Data, nil
}

// revoke revokes an access or refresh token for the client it was issued to.
// The value may still carry TokenPrefix, which is cut first.
// revoke 由签发对象客户端撤销访问令牌或刷新令牌；表单值可能带 TokenPrefix，先裁掉。
func (p *OAuth2ServerProcessor) revoke(rc adapter.RequestContext) (any, error) {
	tok := rc.GetPostForm("access_token")
	if tok == "" {
		tok = rc.GetPostForm("token")
	}
	if tok == "" {
		return nil, errs.ErrOAuth2ParamMissing("access_token")
	}
	clientID := rc.GetPostForm("client_id")
	if clientID == "" {
		return nil, errs.ErrOAuth2ParamMissing("client_id")
	}
	if p.manager != nil {
		tok = p.manager.CutTokenPrefix(tok)
	}
	if err := p.server.RevokeClientToken(rc.Context(), tok, clientID, rc.GetPostForm("client_secret")); err != nil {
		return nil, err
	}
	return map[string]any{"revoked": true}, nil
}

func (p *OAuth2ServerProcessor) doConfirm(rc adapter.RequestContext) (any, error) {
	// A link or an image must not be able to grant consent. This does not replace
	// CSRF protection, which the application still has to add.
	// 不能让一个链接或图片就完成授权同意。这并不能替代 CSRF 防护，应用仍需自行添加。
	if !strings.EqualFold(rc.GetMethod(), "POST") {
		return nil, errs.ErrOAuth2MethodNotAllowed
	}
	clientID := firstNonEmptyParam(rc, "client_id")
	rawScope := firstNonEmptyParam(rc, "scope")
	if p.manager == nil {
		return nil, errs.ErrNotLogin
	}
	tokenValue := p.readToken(rc)
	loginID, err := p.manager.GetLoginID(rc.Context(), tokenValue)
	if err != nil {
		return nil, errs.ErrNotLogin
	}
	// Consent is limited to what the client has contracted | 授权范围不得超出客户端签约范围
	scopes := ParseScopes(rawScope)
	if err := p.template.CheckContractScope(clientID, scopes); err != nil {
		return nil, err
	}
	if err := p.template.SaveGrantScope(rc.Context(), loginID, clientID, scopes); err != nil {
		return nil, err
	}
	return map[string]any{"granted": true}, nil
}

func (p *OAuth2ServerProcessor) doLogin(rc adapter.RequestContext) (any, error) {
	username := rc.GetPostForm("username")
	password := rc.GetPostForm("password")
	if username == "" || password == "" {
		return nil, errs.ErrOAuth2ParamMissing("username/password")
	}
	if p.userAuth == nil {
		return nil, errs.ErrFeatureNotSupportedNamed("oauth2-doLogin")
	}
	if p.manager == nil {
		return nil, errs.ErrNotLogin
	}
	loginID, ok := p.userAuth.CheckCredential(username, password)
	if !ok {
		return nil, errs.ErrOAuth2InvalidUserCredential
	}
	tok, err := p.manager.Login(rc.Context(), loginID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"token": tok, "loginId": loginID}, nil
}

func (p *OAuth2ServerProcessor) clientToken(rc adapter.RequestContext) (any, error) {
	h := p.grants.Get("client_credentials")
	if h == nil {
		return nil, errs.ErrOAuth2InvalidGrantType
	}
	r, err := h.Authorize(rc, granttype.Deps{Server: p.server, Template: p.template})
	if err != nil {
		return nil, err
	}
	return r.Data, nil
}
