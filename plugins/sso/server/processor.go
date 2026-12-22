package server

import (
	"cmp"
	"log/slog"
	"net/url"
	"strings"

	core "github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	satokenctx "github.com/sa-tokens/sa-token-go/core/context"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/plugins/sso/common"
)

const (
	pathSsoAuth        = "/sso/auth"
	pathSsoDoLogin     = "/sso/doLogin"
	pathSsoCheckTicket = "/sso/checkTicket"
	pathSsoSignout     = "/sso/signout"
)

// Processor HTTP entry for SSO server | SSO 服务端 HTTP 入口
type Processor struct {
	tpl     *Template
	checker CredentialChecker
}

// CredentialChecker verifies the name and password sent to /sso/doLogin and
// returns the login id.
// CredentialChecker 校验提交给 /sso/doLogin 的用户名与密码并返回登录 ID。
type CredentialChecker interface {
	CheckCredential(username, password string) (loginID string, ok bool)
}

// SetCredentialChecker enables /sso/doLogin; without it the path refuses every
// request.
// SetCredentialChecker 启用 /sso/doLogin；未设置时该路径拒绝所有请求。
func (p *Processor) SetCredentialChecker(c CredentialChecker) *Processor {
	p.checker = c
	return p
}

// NewProcessor constructs processor | 构造处理器
func NewProcessor(tpl *Template) *Processor {
	return &Processor{tpl: tpl}
}

// Dispatch routes by path | 路由分发
func (p *Processor) Dispatch(rc adapter.RequestContext) (bool, any, error) {
	if rc == nil {
		return false, nil, nil
	}
	switch rc.GetPath() {
	case pathSsoAuth:
		v, err := p.auth(rc)
		return true, v, err
	case pathSsoCheckTicket:
		v, err := p.checkTicket(rc)
		return true, v, err
	case pathSsoSignout:
		v, err := p.signout(rc)
		return true, v, err
	case pathSsoDoLogin:
		v, err := p.doLogin(rc)
		return true, v, err
	default:
		return false, nil, nil
	}
}

// readToken 从请求中读取 Token
// 统一走 ReadTokenFromRequest：Header/Cookie/Query + Authorization Bearer 兜底 + CutTokenPrefix
func (p *Processor) readToken(rc adapter.RequestContext) string {
	return satokenctx.ReadTokenFromRequest(rc, p.tpl.mgr)
}

func (p *Processor) auth(rc adapter.RequestContext) (any, error) {
	redirect := rc.GetQuery("redirect")
	clientID := rc.GetQuery("client")
	if redirect == "" {
		return nil, core.NewOAuth2RequiredParamError("redirect")
	}
	if err := p.tpl.CheckRedirectURL(redirect); err != nil {
		return nil, err
	}
	tokenValue := p.readToken(rc)
	loginID, err := p.tpl.mgr.GetLoginID(rc.Context(), tokenValue)
	if err != nil {
		return map[string]any{"need_login": true, "redirect": redirect}, nil
	}
	ticket, err := p.tpl.CreateTicketAndSave(rc.Context(), clientID, loginID, tokenValue)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(redirect)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("ticket", ticket)
	u.RawQuery = q.Encode()
	return map[string]any{"redirect": u.String()}, nil
}

func (p *Processor) checkTicket(rc adapter.RequestContext) (any, error) {
	ticket := rc.GetPostForm("ticket")
	client := rc.GetPostForm("client")
	sloCallback := rc.GetPostForm("ssoLogoutCall")
	if ticket == "" {
		return nil, core.NewOAuth2RequiredParamError("ticket")
	}
	if err := p.verify(rc, common.ActionCheckTicket, "ticket", "client", "ssoLogoutCall"); err != nil {
		return nil, err
	}
	tm, err := p.tpl.CheckTicketAndDelete(rc.Context(), ticket, client)
	if err != nil {
		return nil, err
	}
	if sloCallback != "" {
		// The ticket is spent, so the sign-in goes on; this client will not be told
		// about a later logout.
		// 票据已用掉，登录照常进行；该客户端之后收不到登出通知。
		if err := p.tpl.RegisterSloCallback(rc.Context(), tm.LoginID, tm.Client, sloCallback); err != nil {
			cmp.Or(p.tpl.cfg.Logger, slog.Default()).Warn("sso: register logout callback failed", "client", tm.Client, "error", err)
		}
	}
	return map[string]any{"loginId": tm.LoginID}, nil
}

func (p *Processor) signout(rc adapter.RequestContext) (any, error) {
	loginID := rc.GetPostForm("loginId")
	if loginID == "" {
		return nil, core.NewOAuth2RequiredParamError("loginId")
	}
	if err := p.verify(rc, common.ActionSignout, "loginId"); err != nil {
		return nil, err
	}
	if err := p.tpl.SsoLogout(rc.Context(), loginID); err != nil {
		return nil, err
	}
	return map[string]any{"signout": true}, nil
}

// verify accepts only a signed POST that has not been seen before.
// verify 只接受签名正确且未出现过的 POST 请求。
func (p *Processor) verify(rc adapter.RequestContext, action string, names ...string) error {
	if !strings.EqualFold(rc.GetMethod(), "POST") {
		return errs.ErrOAuth2MethodNotAllowed
	}
	return common.VerifyForm(rc.Context(), p.tpl.cfg.SecretKey, action, rc.GetPostForm, names, p.tpl.claimNonce)
}

func (p *Processor) doLogin(rc adapter.RequestContext) (any, error) {
	if p.checker == nil {
		return nil, errs.ErrFeatureNotSupportedNamed("sso doLogin without a CredentialChecker")
	}
	if !strings.EqualFold(rc.GetMethod(), "POST") {
		return nil, errs.ErrOAuth2MethodNotAllowed
	}
	name, password := rc.GetPostForm("name"), rc.GetPostForm("password")
	if name == "" {
		return nil, core.NewOAuth2RequiredParamError("name")
	}
	loginID, ok := p.checker.CheckCredential(name, password)
	if !ok || loginID == "" {
		return nil, errs.ErrOAuth2InvalidUserCredential
	}
	tok, err := p.tpl.mgr.Login(rc.Context(), loginID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"token": tok, "loginId": loginID}, nil
}
