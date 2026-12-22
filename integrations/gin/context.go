package gin

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// GinContext Gin request context adapter | Gin请求上下文适配器
type GinContext struct {
	c       *gin.Context
	aborted bool
}

// NewGinContext creates a Gin context adapter | 创建Gin上下文适配器
func NewGinContext(c *gin.Context) adapter.RequestContext {
	return &GinContext{c: c}
}

// Context returns the context of the request | 返回请求的 context
func (g *GinContext) Context() context.Context {
	return g.c.Request.Context()
}

// GetHeader gets request header | 获取请求头
func (g *GinContext) GetHeader(key string) string {
	return g.c.GetHeader(key)
}

// GetQuery gets query parameter | 获取查询参数
func (g *GinContext) GetQuery(key string) string {
	return g.c.Query(key)
}

// GetCookie gets cookie | 获取Cookie
func (g *GinContext) GetCookie(key string) string {
	cookie, _ := g.c.Cookie(key)
	return cookie
}

// SetHeader sets response header | 设置响应头
func (g *GinContext) SetHeader(key, value string) {
	g.c.Header(key, value)
}

// SetCookie sets cookie | 设置Cookie
func (g *GinContext) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {
	// SameSite must be set before the cookie is written | SameSite 必须在写 Cookie 之前设置
	g.c.SetSameSite(http.SameSiteLaxMode)
	g.c.SetCookie(name, value, maxAge, path, domain, secure, httpOnly)
}

// GetClientIP gets client IP address | 获取客户端IP地址
func (g *GinContext) GetClientIP() string {
	return g.c.ClientIP()
}

// GetMethod gets request method | 获取请求方法
func (g *GinContext) GetMethod() string {
	return g.c.Request.Method
}

// GetPath gets request path | 获取请求路径
func (g *GinContext) GetPath() string {
	return g.c.Request.URL.Path
}

// Set sets context value | 设置上下文值
func (g *GinContext) Set(key string, value any) {
	g.c.Set(key, value)
}

// Get gets context value | 获取上下文值
func (g *GinContext) Get(key string) (any, bool) {
	return g.c.Get(key)
}

// ============ Additional Required Methods | 额外必需的方法 ============

// GetHeaders implements adapter.RequestContext.
func (g *GinContext) GetHeaders() map[string][]string {
	return g.c.Request.Header
}

// GetQueryAll implements adapter.RequestContext.
func (g *GinContext) GetQueryAll() map[string][]string {
	return g.c.Request.URL.Query()
}

// GetPostForm implements adapter.RequestContext.
func (g *GinContext) GetPostForm(key string) string {
	return g.c.PostForm(key)
}

// GetBody implements adapter.RequestContext.
func (g *GinContext) GetBody() ([]byte, error) {
	return g.c.GetRawData()
}

// GetURL implements adapter.RequestContext.
func (g *GinContext) GetURL() string {
	return g.c.Request.URL.String()
}

// GetUserAgent implements adapter.RequestContext.
func (g *GinContext) GetUserAgent() string {
	return g.c.GetHeader("User-Agent")
}

// SetCookieWithOptions implements adapter.RequestContext.
func (g *GinContext) SetCookieWithOptions(options *adapter.CookieOptions) {
	// SameSite must be set before the cookie is written | SameSite 必须在写 Cookie 之前设置
	switch options.SameSite {
	case "Strict":
		g.c.SetSameSite(http.SameSiteStrictMode)
	case "Lax":
		g.c.SetSameSite(http.SameSiteLaxMode)
	case "None":
		g.c.SetSameSite(http.SameSiteNoneMode)
	}
	g.c.SetCookie(
		options.Name,
		options.Value,
		options.MaxAge,
		options.Path,
		options.Domain,
		options.Secure,
		options.HttpOnly,
	)
}

// GetString implements adapter.RequestContext.
func (g *GinContext) GetString(key string) string {
	value, exists := g.c.Get(key)
	if !exists {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}

// Abort implements adapter.RequestContext.
func (g *GinContext) Abort() {
	g.aborted = true
	g.c.Abort()
}

// IsAborted implements adapter.RequestContext.
func (g *GinContext) IsAborted() bool {
	return g.aborted
}
