package client

import (
	"context"
	"net/http"
	"strings"
	"time"

	core "github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	satokenctx "github.com/sa-tokens/sa-token-go/core/context"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/plugins/sso/common"
)

const (
	pathClientLogin      = "/sso/login"
	pathClientLogout     = "/sso/logout"
	pathClientLogoutCall = "/sso/logoutCall"
)

// Processor HTTP entry for SSO client | SSO 客户端 HTTP 入口
type Processor struct {
	tpl *Template
}

// NewProcessor constructs client processor | 构造处理器
func NewProcessor(tpl *Template) *Processor {
	return &Processor{tpl: tpl}
}

// Dispatch routes client-side SSO paths | 路由分发
func (p *Processor) Dispatch(rc adapter.RequestContext) (bool, any, error) {
	if rc == nil {
		return false, nil, nil
	}
	switch rc.GetPath() {
	case pathClientLogin:
		v, err := p.login(rc)
		return true, v, err
	case pathClientLogout:
		v, err := p.logout(rc)
		return true, v, err
	case pathClientLogoutCall:
		v, err := p.logoutCall(rc)
		return true, v, err
	default:
		return false, nil, nil
	}
}

func (p *Processor) login(rc adapter.RequestContext) (any, error) {
	ticket := rc.GetQuery("ticket")
	back := rc.GetQuery("back")
	if ticket == "" {
		return map[string]any{
			"redirect": p.tpl.BuildServerAuthURL(rc.GetURL(), back),
		}, nil
	}
	loginID, err := p.tpl.CheckTicket(ticket, "")
	if err != nil {
		return nil, err
	}
	return map[string]any{"loginId": loginID, "back": back}, nil
}

// logout signs out the account of the caller's own session. A request cannot name
// somebody else.
// logout 只登出调用者当前会话所属的账号，请求无法指定别人。
func (p *Processor) logout(rc adapter.RequestContext) (any, error) {
	if p.tpl.mgr == nil {
		return nil, errs.ErrFeatureNotSupportedNamed("sso client logout without a Manager")
	}
	loginID, err := p.tpl.mgr.GetLoginID(rc.Context(), satokenctx.ReadTokenFromRequest(rc, p.tpl.mgr))
	if err != nil {
		return nil, err
	}
	if err := common.LogoutAll(rc.Context(), p.tpl.mgr, loginID); err != nil {
		return nil, err
	}
	if p.tpl.cfg.ServerURL != "" {
		form := common.SignForm(p.tpl.cfg.SecretKey, common.ActionSignout, map[string]string{"loginId": loginID})
		endpoint := strings.TrimRight(p.tpl.cfg.ServerURL, "/") + "/sso/signout"
		resp, err := p.tpl.client.PostForm(endpoint, form)
		if err != nil {
			return nil, core.ErrSsoServerUnreachable
		}
		_ = resp.Body.Close() // Nothing was read from it | 未读取其内容
		// The server refusing means the other systems are still signed in.
		// 服务端拒绝说明其他系统仍处于登录状态。
		if resp.StatusCode != http.StatusOK {
			return nil, core.ErrSsoServerUnreachable
		}
	}
	return map[string]any{"signout": true, "loginId": loginID}, nil
}

func (p *Processor) logoutCall(rc adapter.RequestContext) (any, error) {
	loginID := rc.GetPostForm("loginId")
	if loginID == "" {
		return nil, core.NewOAuth2RequiredParamError("loginId")
	}
	if err := common.VerifyForm(rc.Context(), p.tpl.cfg.SecretKey, common.ActionLogoutCall,
		rc.GetPostForm, []string{"loginId", "client", "evict"}, p.claimNonce); err != nil {
		return nil, err
	}
	if p.tpl.mgr != nil {
		if err := common.LogoutAll(rc.Context(), p.tpl.mgr, loginID); err != nil {
			return nil, err
		}
	}
	return map[string]any{"received": true, "loginId": loginID}, nil
}

// claimNonce records a nonce. Without a Manager the callback changes nothing
// here, so there is nothing a replay could do.
// claimNonce 记录随机串。没有 Manager 时回调在本地不做任何改动，重放也无从生效。
func (p *Processor) claimNonce(ctx context.Context, nonce string, ttl time.Duration) (bool, error) {
	if p.tpl.mgr == nil {
		return true, nil
	}
	st := store.New(p.tpl.mgr.GetStorage(), p.tpl.mgr.GetConfig().KeyPrefix)
	return st.SetNX(ctx, "sso:client-nonce:"+nonce, "1", ttl)
}
