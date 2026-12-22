package echo

import (
	"github.com/sa-tokens/sa-token-go/core/httpx"

	"github.com/labstack/echo/v4"
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin Echo plugin for Sa-Token | Echo插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates an Echo plugin | 创建Echo插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 解析 token 写入 echo.Context，不做登录校验
// TokenInterceptor stores parsed token on echo.Context without login check
func (p *Plugin) TokenInterceptor() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			tok := core.ReadTokenFromRequest(NewEchoContext(c), p.manager)
			c.Set(satokenTokenCtxKey, tok)
			return next(c)
		}
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			rc := NewEchoContext(c)
			d := httpx.Authenticate(rc, p.manager)
			if !d.Allow {
				return writeDecision(c, d)
			}
			c.SetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
			c.Set("satoken", core.NewContext(rc, p.manager))
			return next(c)
		}
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			path := c.Request().URL.Path
			rc := NewEchoContext(c)
			d := httpx.PathAuth(rc, p.manager, path, config)
			if !d.Allow {
				return writeDecision(c, d)
			}
			c.SetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
			if d.LoginID != "" {
				c.Set("satoken", core.NewContext(rc, p.manager))
				c.Set("loginID", d.LoginID)
			}
			return next(c)
		}
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			rc := NewEchoContext(c)
			d := httpx.RequirePermission(rc, p.manager, permission)
			if !d.Allow {
				return writeDecision(c, d)
			}
			c.SetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
			c.Set("satoken", core.NewContext(rc, p.manager))
			return next(c)
		}
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			rc := NewEchoContext(c)
			d := httpx.RequireRole(rc, p.manager, role)
			if !d.Allow {
				return writeDecision(c, d)
			}
			c.SetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
			c.Set("satoken", core.NewContext(rc, p.manager))
			return next(c)
		}
	}
}

// GetTokenFromCtx 获取 TokenInterceptor 写入的 token
func GetTokenFromCtx(c echo.Context) string {
	if v := c.Get(satokenTokenCtxKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken 从Echo上下文获取Sa-Token上下文
func GetSaToken(c echo.Context) (*core.SaTokenContext, bool) {
	satoken := c.Get("satoken")
	if satoken == nil {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(c echo.Context, d httpx.Decision) error {
	return c.JSON(d.Status, map[string]any{"code": d.Code, "message": d.Message, "error": d.Detail})
}
