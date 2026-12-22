package fiberv3

import (
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/stputil"
)

import (
	"github.com/gofiber/fiber/v3"
)

// Annotation lists the checks of one handler, see httpx.Annotation.
// Annotation 描述一个处理器的校验项，见 httpx.Annotation。
type Annotation = httpx.Annotation

// GetHandler wraps a handler with annotation checks against the default Manager.
// GetHandler 用默认 Manager 为处理器加上注解校验。
func GetHandler(handler fiber.Handler, annotations ...*Annotation) fiber.Handler {
	return annotationHandler(stputil.GetManager, handler, annotations...)
}

// GetHandler wraps a handler with annotation checks against the Manager of the
// plugin, for applications with more than one account system.
// GetHandler 用插件自己的 Manager 做注解校验，供多账号体系使用。
func (p *Plugin) GetHandler(handler fiber.Handler, annotations ...*Annotation) fiber.Handler {
	return annotationHandler(func() *core.Manager { return p.manager }, handler, annotations...)
}

// annotationHandler builds the handler; manager is resolved per request, so the
// default Manager may be installed after the routes.
// annotationHandler 构造处理器；manager 在每次请求时取值，默认 Manager 可以晚于路由注册安装。
func annotationHandler(manager func() *core.Manager, handler fiber.Handler, annotations ...*Annotation) fiber.Handler {
	ann := firstAnnotation(annotations)
	return func(c fiber.Ctx) error {
		d := httpx.Check(NewFiberContext(c), manager(), ann)
		if !d.Allow {
			return writeDecision(c, d)
		}
		c.SetContext(stputil.NewContext(c.Context(), d.LoginID))
		if handler != nil {
			return handler(c)
		}
		return c.Next()
	}
}

// firstAnnotation returns the first annotation, or nil | 返回第一个注解，没有则为 nil
func firstAnnotation(annotations []*Annotation) *Annotation {
	if len(annotations) == 0 {
		return nil
	}
	return annotations[0]
}

// CheckLoginMiddleware decorator for login checking | 检查登录装饰器
func CheckLoginMiddleware() fiber.Handler {
	return GetHandler(nil, &Annotation{CheckLogin: true})
}

// CheckRoleMiddleware decorator for role checking | 检查角色装饰器
func CheckRoleMiddleware(roles ...string) fiber.Handler {
	return GetHandler(nil, &Annotation{CheckRole: roles})
}

// CheckPermissionMiddleware decorator for permission checking | 检查权限装饰器
func CheckPermissionMiddleware(perms ...string) fiber.Handler {
	return GetHandler(nil, &Annotation{CheckPermission: perms})
}

// CheckDisableMiddleware decorator for checking if account is disabled | 检查是否被封禁装饰器
func CheckDisableMiddleware() fiber.Handler {
	return GetHandler(nil, &Annotation{CheckDisable: true})
}

// IgnoreMiddleware decorator to ignore authentication | 忽略认证装饰器
func IgnoreMiddleware() fiber.Handler {
	return GetHandler(nil, &Annotation{Ignore: true})
}
