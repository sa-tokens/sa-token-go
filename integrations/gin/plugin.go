package gin

import (
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin Gin plugin for Sa-Token | Gin插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates a Gin plugin | 创建Gin插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

// satokenTokenCtxKey TokenInterceptor 在 gin.Context 中存放解析后 token 的键
const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 提前从 Header/Cookie/Query 解析 token 并写入 gin.Context，不做登录校验
// TokenInterceptor reads token from request and stores it on gin.Context; does not enforce login
func (p *Plugin) TokenInterceptor() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := NewGinContext(c)
		tok := core.ReadTokenFromRequest(ctx, p.manager)
		c.Set(satokenTokenCtxKey, tok)
		c.Next()
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		rc := NewGinContext(c)
		d := httpx.Authenticate(rc, p.manager)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(stputil.NewContext(c.Request.Context(), d.LoginID))
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next()
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		rc := NewGinContext(c)
		d := httpx.PathAuth(rc, p.manager, path, config)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(stputil.NewContext(c.Request.Context(), d.LoginID))
		if d.LoginID != "" {
			c.Set("satoken", core.NewContext(rc, p.manager))
			c.Set("loginID", d.LoginID)
		}
		c.Next()
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		rc := NewGinContext(c)
		d := httpx.RequirePermission(rc, p.manager, permission)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(stputil.NewContext(c.Request.Context(), d.LoginID))
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next()
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) gin.HandlerFunc {
	return func(c *gin.Context) {
		rc := NewGinContext(c)
		d := httpx.RequireRole(rc, p.manager, role)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(stputil.NewContext(c.Request.Context(), d.LoginID))
		c.Set("satoken", core.NewContext(rc, p.manager))
		c.Next()
	}
}

// LogoutHandler logout handler | 登出处理器
func (p *Plugin) LogoutHandler(c *gin.Context) {
	rc := NewGinContext(c)
	if d := httpx.Logout(rc, p.manager); !d.Allow {
		writeDecision(c, d)
		return
	}
	writeSuccessResponse(c, gin.H{"message": "logout successful"})
}

// UserInfoHandler user info handler example | 获取用户信息处理器示例
func (p *Plugin) UserInfoHandler(c *gin.Context) {
	ctx := NewGinContext(c)
	saCtx := core.NewContext(ctx, p.manager)

	loginID, err := saCtx.GetLoginID()
	if err != nil {
		writeErrorResponse(c, err)
		return
	}

	// Get user permissions and roles | 获取用户权限和角色
	permissions, _ := p.manager.GetPermissions(c.Request.Context(), loginID)
	roles, _ := p.manager.GetRoles(c.Request.Context(), loginID)

	writeSuccessResponse(c, gin.H{
		"loginId":     loginID,
		"permissions": permissions,
		"roles":       roles,
	})
}

// GetTokenFromCtx 读取 TokenInterceptor 写入的 token（未挂载拦截器时返回空串）
// GetTokenFromCtx returns the token stashed by TokenInterceptor
func GetTokenFromCtx(c *gin.Context) string {
	if v, ok := c.Get(satokenTokenCtxKey); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken gets Sa-Token context from Gin context | 从Gin上下文获取Sa-Token上下文
func GetSaToken(c *gin.Context) (*core.SaTokenContext, bool) {
	satoken, exists := c.Get("satoken")
	if !exists {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeErrorResponse writes the refusal that matches err | 按 err 写出对应的拒绝响应
func writeErrorResponse(c *gin.Context, err error) {
	writeDecision(c, httpx.Deny(err))
}

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(c *gin.Context, d httpx.Decision) {
	c.JSON(d.Status, gin.H{"code": d.Code, "message": d.Message, "error": d.Detail})
}

// writeSuccessResponse writes a standardized success response | 写入标准化的成功响应
func writeSuccessResponse(c *gin.Context, data any) {
	c.JSON(http.StatusOK, gin.H{
		"code":    core.CodeSuccess,
		"message": "success",
		"data":    data,
	})
}
