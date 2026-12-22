package iris

import (
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"

	irisfw "github.com/kataras/iris/v12"
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin wraps a sa-token Manager and exposes middlewares / example handlers to Iris.
// Plugin 封装 sa-token Manager，向 Iris 暴露中间件与示例 Handler。
type Plugin struct {
	manager *core.Manager
}

// NewPlugin constructs a Plugin. The manager must be non-nil and is owned by the caller.
// NewPlugin 构造 Plugin；manager 必须非空，其生命周期由调用方负责。
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{manager: manager}
}

// satokenTokenCtxKey is the key under which TokenInterceptor stores the parsed token.
// satokenTokenCtxKey TokenInterceptor 写入 iris.Context 的 token 键名。
const satokenTokenCtxKey = "satoken_token"

// satokenCtxKey is the key under which auth middlewares store the *SaTokenContext.
// satokenCtxKey 鉴权中间件写入的 *SaTokenContext 键名。
const satokenCtxKey = "satoken"

// satokenLoginIDKey is the key under which PathAuthMiddleware writes back the loginID.
// satokenLoginIDKey PathAuthMiddleware 在鉴权通过时回写的 loginID 键名。
const satokenLoginIDKey = "loginID"

// TokenInterceptor parses the token from the request and stores it on the context.
// It does NOT enforce login; use AuthMiddleware for that.
// Usage: app.Use(p.TokenInterceptor()), then read via GetTokenFromCtx(c).
// TokenInterceptor 仅解析 token 写入上下文，不做登录校验。
// 用法：app.Use(p.TokenInterceptor()) 之后通过 GetTokenFromCtx(c) 读取。
func (p *Plugin) TokenInterceptor() irisfw.Handler {
	return func(c irisfw.Context) {
		tok := core.ReadTokenFromRequest(NewIrisContext(c), p.manager)
		c.Values().Set(satokenTokenCtxKey, tok)
		c.Next()
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() irisfw.Handler {
	return func(c irisfw.Context) {
		rc := NewIrisContext(c)
		d := httpx.Authenticate(rc, p.manager)
		if !d.Allow {
			writeDecision(c, d)
			c.StopExecution()
			return
		}
		c.ResetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
		c.Values().Set(satokenCtxKey, core.NewContext(rc, p.manager))
		c.Next()
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) irisfw.Handler {
	return func(c irisfw.Context) {
		path := c.Request().URL.Path
		rc := NewIrisContext(c)
		d := httpx.PathAuth(rc, p.manager, path, config)
		if !d.Allow {
			writeDecision(c, d)
			c.StopExecution()
			return
		}
		c.ResetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
		if d.LoginID != "" {
			c.Values().Set(satokenCtxKey, core.NewContext(rc, p.manager))
			c.Values().Set(satokenLoginIDKey, d.LoginID)
		}
		c.Next()
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) irisfw.Handler {
	return func(c irisfw.Context) {
		rc := NewIrisContext(c)
		d := httpx.RequirePermission(rc, p.manager, permission)
		if !d.Allow {
			writeDecision(c, d)
			c.StopExecution()
			return
		}
		c.ResetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
		c.Values().Set(satokenCtxKey, core.NewContext(rc, p.manager))
		c.Next()
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) irisfw.Handler {
	return func(c irisfw.Context) {
		rc := NewIrisContext(c)
		d := httpx.RequireRole(rc, p.manager, role)
		if !d.Allow {
			writeDecision(c, d)
			c.StopExecution()
			return
		}
		c.ResetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
		c.Values().Set(satokenCtxKey, core.NewContext(rc, p.manager))
		c.Next()
	}
}

// LogoutHandler logs out the login session associated with the current token.
// LogoutHandler 登出当前 token 对应的登录态。
func (p *Plugin) LogoutHandler(c irisfw.Context) {
	rc := NewIrisContext(c)
	if d := httpx.Logout(rc, p.manager); !d.Allow {
		writeDecision(c, d)
		return
	}
	writeSuccessResponse(c, map[string]any{"message": "logout successful"})
}

// UserInfoHandler returns loginID, permissions and roles for the logged-in user (demo).
// UserInfoHandler 返回登录用户的 loginID、权限与角色列表（示例用途）。
func (p *Plugin) UserInfoHandler(c irisfw.Context) {
	saCtx := core.NewContext(NewIrisContext(c), p.manager)
	loginID, err := saCtx.GetLoginID()
	if err != nil {
		writeErrorResponse(c, err)
		return
	}
	permissions, _ := p.manager.GetPermissions(c.Request().Context(), loginID)
	roles, _ := p.manager.GetRoles(c.Request().Context(), loginID)
	writeSuccessResponse(c, map[string]any{
		"loginId":     loginID,
		"permissions": permissions,
		"roles":       roles,
	})
}

// GetTokenFromCtx returns the token saved by TokenInterceptor, or "" when absent.
// GetTokenFromCtx 读取 TokenInterceptor 写入的 token；未挂拦截器时返回空串。
func GetTokenFromCtx(c irisfw.Context) string {
	if v := c.Values().Get(satokenTokenCtxKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken fetches the SaTokenContext stashed by an auth middleware.
// GetSaToken 从 iris.Context 取出鉴权中间件存放的 SaTokenContext。
func GetSaToken(c irisfw.Context) (*core.SaTokenContext, bool) {
	v := c.Values().Get(satokenCtxKey)
	if v == nil {
		return nil, false
	}
	ctx, ok := v.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Standardized response helpers | 标准化响应辅助函数 ============

// writeErrorResponse writes the refusal that matches err | 按 err 写出对应的拒绝响应
func writeErrorResponse(c irisfw.Context, err error) {
	writeDecision(c, httpx.Deny(err))
}

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(c irisfw.Context, d httpx.Decision) {
	c.StatusCode(d.Status)
	// The status is already sent; a failed write cannot be reported.
	// 状态码已经发出，写入失败无法再上报。
	// The status is sent; if the client is gone there is nothing left to do.
	// 状态码已发出；客户端断开时无事可做。
	_ = c.JSON(map[string]any{"code": d.Code, "message": d.Message})
}

// writeSuccessResponse writes a unified success JSON. | writeSuccessResponse 输出统一成功 JSON。
func writeSuccessResponse(c irisfw.Context, data any) {
	c.StatusCode(http.StatusOK)
	// The status is sent; if the client is gone there is nothing left to do.
	// 状态码已发出；客户端断开时无事可做。
	_ = c.JSON(map[string]any{
		"code":    core.CodeSuccess,
		"message": "success",
		"data":    data,
	})
}
