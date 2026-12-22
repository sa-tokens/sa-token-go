// Package fiberv3 integrates Sa-Token with Fiber v3.
// Package fiberv3 将 Sa-Token 集成到 Fiber v3。
package fiberv3

import (
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/stputil"
)

import (
	"github.com/gofiber/fiber/v3"
)

// Plugin Fiber v3 plugin for Sa-Token | Fiber v3 插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates a Fiber v3 plugin | 创建 Fiber v3 插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 解析 token 写入 Locals，不做登录校验
func (p *Plugin) TokenInterceptor() fiber.Handler {
	return func(c fiber.Ctx) error {
		tok := core.ReadTokenFromRequest(NewFiberContext(c), p.manager)
		c.Locals(satokenTokenCtxKey, tok)
		return c.Next()
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		rc := NewFiberContext(c)
		d := httpx.Authenticate(rc, p.manager)
		if !d.Allow {
			return writeDecision(c, d)
		}
		c.SetContext(stputil.NewContext(c.Context(), d.LoginID))
		c.Locals("satoken", core.NewContext(rc, p.manager))
		return c.Next()
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) fiber.Handler {
	return func(c fiber.Ctx) error {
		path := c.Path()
		rc := NewFiberContext(c)
		d := httpx.PathAuth(rc, p.manager, path, config)
		if !d.Allow {
			return writeDecision(c, d)
		}
		c.SetContext(stputil.NewContext(c.Context(), d.LoginID))
		if d.LoginID != "" {
			c.Locals("satoken", core.NewContext(rc, p.manager))
			c.Locals("loginID", d.LoginID)
		}
		return c.Next()
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) fiber.Handler {
	return func(c fiber.Ctx) error {
		rc := NewFiberContext(c)
		d := httpx.RequirePermission(rc, p.manager, permission)
		if !d.Allow {
			return writeDecision(c, d)
		}
		c.SetContext(stputil.NewContext(c.Context(), d.LoginID))
		c.Locals("satoken", core.NewContext(rc, p.manager))
		return c.Next()
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) fiber.Handler {
	return func(c fiber.Ctx) error {
		rc := NewFiberContext(c)
		d := httpx.RequireRole(rc, p.manager, role)
		if !d.Allow {
			return writeDecision(c, d)
		}
		c.SetContext(stputil.NewContext(c.Context(), d.LoginID))
		c.Locals("satoken", core.NewContext(rc, p.manager))
		return c.Next()
	}
}

// GetTokenFromCtx 获取 TokenInterceptor 写入的 token
func GetTokenFromCtx(c fiber.Ctx) string {
	if v := c.Locals(satokenTokenCtxKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken 从Fiber上下文获取Sa-Token上下文
func GetSaToken(c fiber.Ctx) (*core.SaTokenContext, bool) {
	satoken := c.Locals("satoken")
	if satoken == nil {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(c fiber.Ctx, d httpx.Decision) error {
	return c.Status(d.Status).JSON(fiber.Map{"code": d.Code, "message": d.Message, "error": d.Detail})
}
