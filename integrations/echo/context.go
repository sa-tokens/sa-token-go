package echo

import (
	"context"
	"io"
	"maps"
	"net/http"

	"github.com/labstack/echo/v4"
	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// EchoContext Echo request context adapter | Echo请求上下文适配器
type EchoContext struct {
	c       echo.Context
	aborted bool
}

// NewEchoContext creates an Echo context adapter | 创建Echo上下文适配器
func NewEchoContext(c echo.Context) adapter.RequestContext {
	return &EchoContext{c: c}
}

// Context returns the context of the request | 返回请求的 context
func (e *EchoContext) Context() context.Context {
	return e.c.Request().Context()
}

// GetHeader gets request header | 获取请求头
func (e *EchoContext) GetHeader(key string) string {
	return e.c.Request().Header.Get(key)
}

// GetQuery gets query parameter | 获取查询参数
func (e *EchoContext) GetQuery(key string) string {
	return e.c.QueryParam(key)
}

// GetCookie gets cookie | 获取Cookie
func (e *EchoContext) GetCookie(key string) string {
	cookie, err := e.c.Cookie(key)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// SetHeader sets response header | 设置响应头
func (e *EchoContext) SetHeader(key, value string) {
	e.c.Response().Header().Set(key, value)
}

// SetCookie sets cookie | 设置Cookie
func (e *EchoContext) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {
	cookie := new(http.Cookie)
	cookie.Name = name
	cookie.Value = value
	cookie.MaxAge = maxAge
	cookie.Path = path
	cookie.Domain = domain
	cookie.Secure = secure
	cookie.HttpOnly = httpOnly
	cookie.SameSite = http.SameSiteLaxMode
	e.c.SetCookie(cookie)
}

// GetClientIP gets client IP address | 获取客户端IP地址
func (e *EchoContext) GetClientIP() string {
	return e.c.RealIP()
}

// GetMethod gets request method | 获取请求方法
func (e *EchoContext) GetMethod() string {
	return e.c.Request().Method
}

// GetPath gets request path | 获取请求路径
func (e *EchoContext) GetPath() string {
	return e.c.Request().URL.Path
}

// Set sets context value | 设置上下文值
func (e *EchoContext) Set(key string, value any) {
	e.c.Set(key, value)
}

// Get gets context value | 获取上下文值
func (e *EchoContext) Get(key string) (any, bool) {
	value := e.c.Get(key)
	return value, value != nil
}

// ============ Additional Required Methods | 额外必需的方法 ============

// GetHeaders implements adapter.RequestContext.
func (e *EchoContext) GetHeaders() map[string][]string {
	headers := make(map[string][]string)
	maps.Copy(headers, e.c.Request().Header)
	return headers
}

// GetQueryAll implements adapter.RequestContext.
func (e *EchoContext) GetQueryAll() map[string][]string {
	query := e.c.Request().URL.Query()
	params := make(map[string][]string)
	maps.Copy(params, query)
	return params
}

// GetPostForm implements adapter.RequestContext.
func (e *EchoContext) GetPostForm(key string) string {
	return e.c.FormValue(key)
}

// GetBody implements adapter.RequestContext.
func (e *EchoContext) GetBody() ([]byte, error) {
	body := e.c.Request().Body
	if body == nil {
		return nil, nil
	}
	// The body has been read or the read failed; Close adds nothing.
	// 正文已读完或已读失败，关闭错误不影响结果。
	defer func() { _ = body.Close() }()
	return io.ReadAll(body)
}

// GetURL implements adapter.RequestContext.
func (e *EchoContext) GetURL() string {
	return e.c.Request().URL.String()
}

// GetUserAgent implements adapter.RequestContext.
func (e *EchoContext) GetUserAgent() string {
	return e.c.Request().UserAgent()
}

// SetCookieWithOptions implements adapter.RequestContext.
func (e *EchoContext) SetCookieWithOptions(options *adapter.CookieOptions) {
	cookie := &http.Cookie{
		Name:     options.Name,
		Value:    options.Value,
		Path:     options.Path,
		Domain:   options.Domain,
		MaxAge:   options.MaxAge,
		Secure:   options.Secure,
		HttpOnly: options.HttpOnly,
		SameSite: http.SameSiteLaxMode, // Default to Lax
	}

	// Set SameSite attribute
	switch options.SameSite {
	case "Strict":
		cookie.SameSite = http.SameSiteStrictMode
	case "Lax":
		cookie.SameSite = http.SameSiteLaxMode
	case "None":
		cookie.SameSite = http.SameSiteNoneMode
	}

	e.c.SetCookie(cookie)
}

// GetString implements adapter.RequestContext.
func (e *EchoContext) GetString(key string) string {
	value := e.c.Get(key)
	if value == nil {
		return ""
	}
	if str, ok := value.(string); ok {
		return str
	}
	return ""
}

// Abort implements adapter.RequestContext.
func (e *EchoContext) Abort() {
	e.aborted = true
}

// IsAborted implements adapter.RequestContext.
func (e *EchoContext) IsAborted() bool {
	return e.aborted
}
