package hertz

import (
	"context"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/utils"
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin Hertz plugin for Sa-Token | Hertz插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates a Hertz plugin | 创建Hertz插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 将解析到的 token 写入 RequestContext，不做登录校验
func (p *Plugin) TokenInterceptor() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		tok := core.ReadTokenFromRequest(NewHertzContext(ctx, c), p.manager)
		c.Set(satokenTokenCtxKey, tok)
		c.Next(ctx)
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		rc := NewHertzContext(ctx, c)
		d := httpx.Authenticate(rc, p.manager)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		ctx = stputil.NewContext(ctx, d.LoginID)
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next(ctx)
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		path := string(c.Path())
		rc := NewHertzContext(ctx, c)
		d := httpx.PathAuth(rc, p.manager, path, config)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		ctx = stputil.NewContext(ctx, d.LoginID)
		if d.LoginID != "" {
			c.Set("satoken", core.NewContext(rc, p.manager))
			c.Set("loginID", d.LoginID)
		}
		c.Next(ctx)
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		rc := NewHertzContext(ctx, c)
		d := httpx.RequirePermission(rc, p.manager, permission)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		ctx = stputil.NewContext(ctx, d.LoginID)
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next(ctx)
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) app.HandlerFunc {
	return func(ctx context.Context, c *app.RequestContext) {
		rc := NewHertzContext(ctx, c)
		d := httpx.RequireRole(rc, p.manager, role)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		ctx = stputil.NewContext(ctx, d.LoginID)
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next(ctx)
	}
}

// LogoutHandler logout handler | 登出处理器
func (p *Plugin) LogoutHandler(ctx context.Context, c *app.RequestContext) {
	rc := NewHertzContext(ctx, c)
	if d := httpx.Logout(rc, p.manager); !d.Allow {
		writeDecision(c, d)
		return
	}
	writeSuccessResponse(c, utils.H{"message": "logout successful"})
}

// UserInfoHandler user info handler example | 获取用户信息处理器示例
func (p *Plugin) UserInfoHandler(ctx context.Context, c *app.RequestContext) {
	hCtx := NewHertzContext(ctx, c)
	saCtx := core.NewContext(hCtx, p.manager)

	loginID, err := saCtx.GetLoginID()
	if err != nil {
		writeErrorResponse(c, err)
		return
	}

	// Get user permissions and roles | 获取用户权限和角色
	permissions, _ := p.manager.GetPermissions(ctx, loginID)
	roles, _ := p.manager.GetRoles(ctx, loginID)

	writeSuccessResponse(c, utils.H{
		"loginId":     loginID,
		"permissions": permissions,
		"roles":       roles,
	})
}

// GetTokenFromCtx 读取 TokenInterceptor 写入的 token
func GetTokenFromCtx(c *app.RequestContext) string {
	if v, ok := c.Get(satokenTokenCtxKey); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken gets Sa-Token context from Hertz context | 从Hertz上下文获取Sa-Token上下文
func GetSaToken(c *app.RequestContext) (*core.SaTokenContext, bool) {
	satoken, exists := c.Get("satoken")
	if !exists {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeErrorResponse writes the refusal that matches err | 按 err 写出对应的拒绝响应
func writeErrorResponse(c *app.RequestContext, err error) {
	writeDecision(c, httpx.Deny(err))
}

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(c *app.RequestContext, d httpx.Decision) {
	c.JSON(d.Status, utils.H{"code": d.Code, "message": d.Message, "error": d.Detail})
}

// writeSuccessResponse writes a standardized success response | 写入标准化的成功响应
func writeSuccessResponse(c *app.RequestContext, data any) {
	c.JSON(http.StatusOK, utils.H{
		"code":    core.CodeSuccess,
		"message": "success",
		"data":    data,
	})
}
