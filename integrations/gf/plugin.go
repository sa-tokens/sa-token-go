package gf

import (
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"
	"strings"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

type MiddlewareType string

var (
	MiddlewareTypeOr  MiddlewareType = "MiddlewareTypeOr"  // Logical OR permission mode | “或” 逻辑权限模式
	MiddlewareTypeAnd MiddlewareType = "MiddlewareTypeAnd" // Logical AND permission mode | “与” 逻辑权限模式
)

// Plugin GoFrame plugin for Sa-Token | GoFrame插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates an GoFrame plugin | 创建GoFrame插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 解析 token 写入 GoFrame 请求上下文变量
func (p *Plugin) TokenInterceptor() ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		ctx := NewGFContext(r)
		tok := core.ReadTokenFromRequest(ctx, p.manager)
		r.SetCtxVar(satokenTokenCtxKey, tok)
		r.Middleware.Next()
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		rc := NewGFContext(r)
		d := httpx.Authenticate(rc, p.manager)
		if !d.Allow {
			writeDecision(r, d)
			return
		}
		r.SetCtx(stputil.NewContext(r.Context(), d.LoginID))
		r.SetCtxVar("satoken", core.NewContext(rc, p.manager))
		r.Middleware.Next()
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		path := r.Request.URL.Path
		rc := NewGFContext(r)
		d := httpx.PathAuth(rc, p.manager, path, config)
		if !d.Allow {
			writeDecision(r, d)
			return
		}
		r.SetCtx(stputil.NewContext(r.Context(), d.LoginID))
		if d.LoginID != "" {
			r.SetCtxVar("satoken", core.NewContext(rc, p.manager))
			r.SetCtxVar("loginID", d.LoginID)
		}
		r.Middleware.Next()
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		rc := NewGFContext(r)
		d := httpx.RequirePermission(rc, p.manager, permission)
		if !d.Allow {
			writeDecision(r, d)
			return
		}
		r.SetCtx(stputil.NewContext(r.Context(), d.LoginID))
		r.SetCtxVar("satoken", core.NewContext(rc, p.manager))
		r.Middleware.Next()
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		rc := NewGFContext(r)
		d := httpx.RequireRole(rc, p.manager, role)
		if !d.Allow {
			writeDecision(r, d)
			return
		}
		r.SetCtx(stputil.NewContext(r.Context(), d.LoginID))
		r.SetCtxVar("satoken", core.NewContext(rc, p.manager))
		r.Middleware.Next()
	}
}

// HandlerAuthMiddleware — Authentication check middleware | 认证校验中间件
func (p *Plugin) HandlerAuthMiddleware(authFailedFunc ...func(r *ghttp.Request)) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		ctx := NewGFContext(r)
		saCtx := core.NewContext(ctx, p.manager)
		// Check login | 检查登录
		if err := saCtx.CheckLogin(); err != nil {
			if len(authFailedFunc) > 0 && authFailedFunc[0] != nil {
				authFailedFunc[0](r)
				return
			}
			writeErrorResponse(r, err)
			return
		}

		// Store Sa-Token context in GoFrame context | 将Sa-Token上下文存储到GoFrame上下文
		r.SetCtxVar("satoken", saCtx)

		r.Middleware.Next()
	}
}

// HandlerPermissionRequiredMiddleware — Permission check middleware | 权限校验中间件
func (p *Plugin) HandlerPermissionRequiredMiddleware(middlewareType MiddlewareType, permissions []string, permFailedFunc ...func(r *ghttp.Request)) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		ctx := NewGFContext(r)
		saCtx := core.NewContext(ctx, p.manager)
		loginID, err := saCtx.GetLoginID()
		if err != nil {
			if len(permFailedFunc) > 0 && permFailedFunc[0] != nil {
				permFailedFunc[0](r)
				return
			}
			writeErrorResponse(r, err)
			return
		}

		// No permission listed still means a signed-in caller is required.
		// 未列出权限时仍要求调用方已登录。
		if len(permissions) == 0 {
			r.Middleware.Next()
			return
		}

		var hasPerm bool
		switch middlewareType {
		case MiddlewareTypeOr:
			hasPerm = saCtx.GetManager().HasPermissionsOr(r.Context(), loginID, permissions) // OR check | 任一权限满足即可
		case MiddlewareTypeAnd:
			hasPerm = saCtx.GetManager().HasPermissionsAnd(r.Context(), loginID, permissions) // AND check | 所有权限都需满足
		default:
			hasPerm = false
		}

		if !hasPerm { // No permission | 权限不足
			if len(permFailedFunc) > 0 && permFailedFunc[0] != nil {
				permFailedFunc[0](r)
				return
			}
			writeErrorResponse(r, core.NewPermissionDeniedError(strings.Join(permissions, ",")))
			return
		}

		r.Middleware.Next() // Continue | 继续执行
	}
}

// HandlerRoleRequiredMiddleware — Role check middleware | 角色校验中间件
func (p *Plugin) HandlerRoleRequiredMiddleware(middlewareType MiddlewareType, roles []string, roleFailedFunc ...func(r *ghttp.Request)) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		ctx := NewGFContext(r)
		saCtx := core.NewContext(ctx, p.manager)
		loginID, err := saCtx.GetLoginID()
		if err != nil {
			if len(roleFailedFunc) > 0 && roleFailedFunc[0] != nil {
				roleFailedFunc[0](r)
				return
			}
			writeErrorResponse(r, err)
			return
		}

		// No role listed still means a signed-in caller is required.
		// 未列出角色时仍要求调用方已登录。
		if len(roles) == 0 {
			r.Middleware.Next()
			return
		}

		var hasRole bool
		switch middlewareType {
		case MiddlewareTypeOr:
			hasRole = saCtx.GetManager().HasRolesOr(r.Context(), loginID, roles) // OR mode | 任一角色满足即可
		case MiddlewareTypeAnd:
			hasRole = saCtx.GetManager().HasRolesAnd(r.Context(), loginID, roles) // AND mode | 所有角色都需满足
		default:
			hasRole = false
		}

		if !hasRole { // No required role | 无权限角色
			if len(roleFailedFunc) > 0 && roleFailedFunc[0] != nil {
				roleFailedFunc[0](r)
				return
			}
			writeErrorResponse(r, core.NewRoleDeniedError(strings.Join(roles, ",")))
			return
		}

		r.Middleware.Next() // Continue | 继续执行
	}
}

// UserInfoHandler user info handler example | 获取用户信息处理器示例
func (p *Plugin) UserInfoHandler(r *ghttp.Request) {
	ctx := NewGFContext(r)
	saCtx := core.NewContext(ctx, p.manager)

	loginID, err := saCtx.GetLoginID()
	if err != nil {
		writeErrorResponse(r, err)
		return
	}

	// Get user permissions and roles | 获取用户权限和角色
	permissions, _ := p.manager.GetPermissions(r.Context(), loginID)
	roles, _ := p.manager.GetRoles(r.Context(), loginID)

	writeSuccessResponse(r, g.Map{
		"loginId":     loginID,
		"permissions": permissions,
		"roles":       roles,
	})
}

// GetTokenFromCtx 读取 TokenInterceptor 写入的 token
func GetTokenFromCtx(r *ghttp.Request) string {
	if r == nil {
		return ""
	}
	return r.GetCtxVar(satokenTokenCtxKey).String()
}

// GetSaToken 从GoFrame上下文获取Sa-Token上下文
func GetSaToken(r *ghttp.Request) (*core.SaTokenContext, bool) {
	satoken := r.GetCtx().Value("satoken")
	if satoken == nil {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeErrorResponse writes the refusal that matches err | 按 err 写出对应的拒绝响应
func writeErrorResponse(r *ghttp.Request, err error) {
	writeDecision(r, httpx.Deny(err))
}

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(r *ghttp.Request, d httpx.Decision) {
	r.Response.WriteStatusExit(d.Status, g.Map{"code": d.Code, "message": d.Message, "error": d.Detail})
}

// writeSuccessResponse writes a standardized success response | 写入标准化的成功响应
func writeSuccessResponse(r *ghttp.Request, data any) {
	r.Response.WriteStatusExit(http.StatusOK, g.Map{
		"code":    core.CodeSuccess,
		"message": "success",
		"data":    data,
	})
}
