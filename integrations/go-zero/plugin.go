package gozero

import (
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
	"github.com/zeromicro/go-zero/rest"
)

// Plugin provides Sa-Token middleware and handlers for go-zero rest server.
// Plugin 为 go-zero rest 服务提供 Sa-Token 中间件与处理器。
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates a Plugin with the given Manager.
// NewPlugin 使用指定 Manager 创建 Plugin。
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{manager: manager}
}

// TokenInterceptor parses token and stores it on request context (no login check).
// TokenInterceptor 解析 token 并写入 context，不做登录校验。
func (p *Plugin) TokenInterceptor() rest.Middleware {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rc := NewGoZeroContext(w, r)
			tok := core.ReadTokenFromRequest(rc, p.manager)
			next(w, attachTokenToRequest(r, tok))
		}
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() rest.Middleware {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rc := NewGoZeroContext(w, r)
			d := httpx.Authenticate(rc, p.manager)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			r = r.WithContext(stputil.NewContext(r.Context(), d.LoginID))
			next(w, attachSaTokenToRequest(w, r, core.NewContext(rc, p.manager), ""))
		}
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) rest.Middleware {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			rc := NewGoZeroContext(w, r)
			d := httpx.PathAuth(rc, p.manager, path, config)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			r = r.WithContext(stputil.NewContext(r.Context(), d.LoginID))
			if d.LoginID != "" {
				r = attachSaTokenToRequest(w, r, core.NewContext(rc, p.manager), d.LoginID)
			}
			next(w, r)
		}
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) rest.Middleware {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rc := NewGoZeroContext(w, r)
			d := httpx.RequirePermission(rc, p.manager, permission)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			r = r.WithContext(stputil.NewContext(r.Context(), d.LoginID))
			next(w, attachSaTokenToRequest(w, r, core.NewContext(rc, p.manager), ""))
		}
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) rest.Middleware {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rc := NewGoZeroContext(w, r)
			d := httpx.RequireRole(rc, p.manager, role)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			r = r.WithContext(stputil.NewContext(r.Context(), d.LoginID))
			next(w, attachSaTokenToRequest(w, r, core.NewContext(rc, p.manager), ""))
		}
	}
}

// LogoutHandler logs out the token of the request.
// LogoutHandler 登出请求所带的 Token。
func (p *Plugin) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	rc := NewGoZeroContext(w, r)
	if d := httpx.Logout(rc, p.manager); !d.Allow {
		writeDecision(w, d)
		return
	}
	writeSuccessResponse(w, map[string]any{"message": "logout successful"})
}

// LogoutByTokenHandler logs out by token string.
// LogoutByTokenHandler 按 token 字符串登出。
func (p *Plugin) LogoutByTokenHandler(w http.ResponseWriter, r *http.Request) {
	rc := NewGoZeroContext(w, r)
	token := core.ReadTokenFromRequest(rc, p.manager)
	if token == "" {
		writeErrorResponse(w, core.NewNotLoginError())
		return
	}
	if err := p.manager.LogoutByToken(r.Context(), token); err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeSuccessResponse(w, map[string]any{"message": "logout successful"})
}

// UserInfoHandler returns loginId, roles and permissions for current session.
// UserInfoHandler 返回当前会话的 loginId、角色与权限。
func (p *Plugin) UserInfoHandler(w http.ResponseWriter, r *http.Request) {
	rc := NewGoZeroContext(w, r)
	saCtx := core.NewContext(rc, p.manager)
	if err := saCtx.CheckLogin(); err != nil {
		writeErrorResponse(w, err)
		return
	}
	loginID, err := saCtx.GetLoginID()
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	permissions, _ := p.manager.GetPermissions(r.Context(), loginID)
	roles, _ := p.manager.GetRoles(r.Context(), loginID)
	writeSuccessResponse(w, map[string]any{
		"loginId":     loginID,
		"permissions": permissions,
		"roles":       roles,
	})
}

// GetTokenFromCtx returns token stored by TokenInterceptor.
// GetTokenFromCtx 返回 TokenInterceptor 写入的 token。
func GetTokenFromCtx(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := r.Context().Value(ctxKeyToken); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken returns SaTokenContext from request context.
// GetSaToken 从 request context 获取 SaTokenContext。
func GetSaToken(r *http.Request) (*core.SaTokenContext, bool) {
	if r == nil {
		return nil, false
	}
	if v := r.Context().Value(ctxKeySaToken); v != nil {
		if sa, ok := v.(*core.SaTokenContext); ok {
			return sa, true
		}
	}
	return nil, false
}

// GetLoginIDFromCtx returns loginID from PathAuthMiddleware.
// GetLoginIDFromCtx 返回 PathAuthMiddleware 写入的 loginID。
func GetLoginIDFromCtx(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	if v := r.Context().Value(ctxKeyLoginID); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s, true
		}
	}
	return "", false
}
