package chi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin Chi plugin for Sa-Token | Chi插件
type Plugin struct {
	manager *core.Manager
}

// NewPlugin creates a Chi plugin | 创建Chi插件
func NewPlugin(manager *core.Manager) *Plugin {
	return &Plugin{
		manager: manager,
	}
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 解析 token 并注入标准 context，供后续 Handler 与 GetTokenFromCtx 使用
func (p *Plugin) TokenInterceptor() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := NewChiContext(w, r)
			tok := core.ReadTokenFromRequest(ctx, p.manager)
			r = r.WithContext(context.WithValue(r.Context(), satokenTokenCtxKey, tok))
			next.ServeHTTP(w, r)
		})
	}
}

// AuthMiddleware requires a signed-in caller | 认证中间件：要求已登录
func (p *Plugin) AuthMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := NewChiContext(w, r)
			d := httpx.Authenticate(rc, p.manager)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			rc.Set("satoken", core.NewContext(rc, p.manager))
			next.ServeHTTP(w, allowedRequest(rc, d))
		})
	}
}

// PathAuthMiddleware applies the path rules of config | 基于路径的鉴权中间件
func (p *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			rc := NewChiContext(w, r)
			d := httpx.PathAuth(rc, p.manager, path, config)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			if d.LoginID != "" {
				rc.Set("satoken", core.NewContext(rc, p.manager))
				rc.Set("loginID", d.LoginID)
			}
			next.ServeHTTP(w, allowedRequest(rc, d))
		})
	}
}

// PermissionRequired requires a permission | 权限验证中间件
func (p *Plugin) PermissionRequired(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := NewChiContext(w, r)
			d := httpx.RequirePermission(rc, p.manager, permission)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			rc.Set("satoken", core.NewContext(rc, p.manager))
			next.ServeHTTP(w, allowedRequest(rc, d))
		})
	}
}

// RoleRequired requires a role | 角色验证中间件
func (p *Plugin) RoleRequired(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := NewChiContext(w, r)
			d := httpx.RequireRole(rc, p.manager, role)
			if !d.Allow {
				writeDecision(w, d)
				return
			}
			rc.Set("satoken", core.NewContext(rc, p.manager))
			next.ServeHTTP(w, allowedRequest(rc, d))
		})
	}
}

// GetTokenFromCtx 从请求 context 读取 TokenInterceptor 注入的 token
func GetTokenFromCtx(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v := r.Context().Value(satokenTokenCtxKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// GetSaToken 从请求上下文获取Sa-Token上下文
func GetSaToken(r *http.Request) (*core.SaTokenContext, bool) {
	satoken := r.Context().Value("satoken")
	if satoken == nil {
		return nil, false
	}
	ctx, ok := satoken.(*core.SaTokenContext)
	return ctx, ok
}

// ============ Error Handling Helpers | 错误处理辅助函数 ============

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(w http.ResponseWriter, d httpx.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(d.Status)
	// The status is sent; if the client is gone there is nothing left to do.
	// 状态码已发出；客户端断开时无事可做。
	_ = json.NewEncoder(w).Encode(map[string]any{"code": d.Code, "message": d.Message, "error": d.Detail})
}

// allowedRequest returns the request the next handler must see: rc replaces its
// request whenever a value is set, and the login id is recorded on top.
// allowedRequest 返回下一个处理器应当看到的请求：rc 每次写值都会替换请求对象，
// 在其之上再记录登录 ID。
func allowedRequest(rc adapter.RequestContext, d httpx.Decision) *http.Request {
	c, ok := rc.(*ChiContext)
	if !ok {
		return nil
	}
	return c.r.WithContext(stputil.NewContext(c.r.Context(), d.LoginID))
}
