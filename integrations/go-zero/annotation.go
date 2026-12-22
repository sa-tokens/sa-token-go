package gozero

import (
	"net/http"

	"github.com/zeromicro/go-zero/rest"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Annotation lists the checks of one handler, see httpx.Annotation.
// Annotation 描述一个处理器的校验项，见 httpx.Annotation。
type Annotation = httpx.Annotation

// Annotation tag names | 注解标签名
const (
	TagSaCheckLogin      = httpx.TagSaCheckLogin
	TagSaCheckRole       = httpx.TagSaCheckRole
	TagSaCheckPermission = httpx.TagSaCheckPermission
	TagSaCheckDisable    = httpx.TagSaCheckDisable
	TagSaIgnore          = httpx.TagSaIgnore
	TagSaMode            = httpx.TagSaMode
)

// ParseTag parses a comma-separated struct tag | 解析逗号分隔的结构体标签
func ParseTag(tag string) *Annotation { return httpx.ParseTag(tag) }

// GetHandler wraps http.HandlerFunc with annotation auth | 用注解鉴权包装 http.HandlerFunc
func GetHandler(handler http.HandlerFunc, annotations ...*Annotation) http.HandlerFunc {
	return Middleware(annotations...)(func(w http.ResponseWriter, r *http.Request) {
		if handler != nil {
			handler(w, r)
		}
	})
}

// Middleware builds rest.Middleware from an annotation. An inconsistent one
// refuses every request.
// Middleware 根据注解构建 rest.Middleware；注解自相矛盾时拒绝所有请求。
func Middleware(annotations ...*Annotation) rest.Middleware {
	return annotationMiddleware(stputil.GetManager, annotations...)
}

// GetHandler wraps a handler with annotation checks against the Manager of the
// plugin, for applications with more than one account system.
// GetHandler 用插件自己的 Manager 做注解校验，供多账号体系使用。
func (p *Plugin) GetHandler(handler http.HandlerFunc, annotations ...*Annotation) http.HandlerFunc {
	return annotationMiddleware(func() *core.Manager { return p.manager }, annotations...)(func(w http.ResponseWriter, r *http.Request) {
		if handler != nil {
			handler(w, r)
		}
	})
}

// annotationMiddleware is Middleware over the Manager returned by manager, which
// is resolved per request.
// annotationMiddleware 是使用 manager 返回值的 Middleware，每次请求时取值。
func annotationMiddleware(manager func() *core.Manager, annotations ...*Annotation) rest.Middleware {
	ann := firstAnnotation(annotations)
	invalid := invalidAnnotation(ann)
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if invalid != nil {
				writeDecision(w, *invalid)
				return
			}
			if r2, ok := runAnnotationAuth(w, r, manager, ann); ok {
				next(w, r2)
			}
		}
	}
}

// firstAnnotation returns the first annotation, or nil | 返回第一个注解，没有则为 nil
func firstAnnotation(annotations []*Annotation) *Annotation {
	if len(annotations) == 0 {
		return nil
	}
	return annotations[0]
}

// invalidAnnotation is nil for a usable annotation, otherwise the refusal every
// request to the route gets.
// invalidAnnotation 对可用的注解返回 nil，否则返回该路由所有请求都会收到的拒绝结果。
func invalidAnnotation(ann *Annotation) *httpx.Decision {
	if ann == nil {
		return nil
	}
	err := ann.Validate()
	if err == nil {
		return nil
	}
	d := httpx.Deny(core.NewInvalidAnnotationError(err.Error()))
	return &d
}

// WithAnnotation builds middleware from a custom annotation | 用自定义注解构建中间件
func WithAnnotation(ann *Annotation) rest.Middleware {
	return Middleware(ann)
}

// HandlerWithAnnotations bundles handler and annotations.
// HandlerWithAnnotations 组合 Handler 与注解。
type HandlerWithAnnotations struct {
	Handler     http.HandlerFunc
	Annotations []*Annotation
}

// ToHandler converts to http.HandlerFunc.
// ToHandler 转为 http.HandlerFunc。
func (h *HandlerWithAnnotations) ToHandler() http.HandlerFunc {
	return GetHandler(h.Handler, h.Annotations...)
}

// ToMiddleware converts to rest.Middleware.
// ToMiddleware 转为 rest.Middleware。
func (h *HandlerWithAnnotations) ToMiddleware() rest.Middleware {
	return Middleware(h.Annotations...)
}

// CheckRole returns middleware that requires any of the roles.
// CheckRole 返回要求任一角色的中间件。
func CheckRole(roles ...string) rest.Middleware {
	return Middleware(&Annotation{CheckRole: roles})
}

// CheckPermission returns middleware that requires any of the permissions.
// CheckPermission 返回要求任一权限的中间件。
func CheckPermission(perms ...string) rest.Middleware {
	return Middleware(&Annotation{CheckPermission: perms})
}

// CheckDisable returns middleware that rejects disabled accounts.
// CheckDisable 返回拒绝封禁账号的中间件。
func CheckDisable() rest.Middleware {
	return Middleware(&Annotation{CheckDisable: true})
}

// Ignore returns middleware that skips auth checks.
// Ignore 返回跳过鉴权的中间件。
func Ignore() rest.Middleware {
	return Middleware(&Annotation{Ignore: true})
}

// CheckLoginMiddleware returns middleware that requires login.
// CheckLoginMiddleware 返回要求登录的中间件（包内不与 export.CheckLogin 重名）。
func CheckLoginMiddleware() rest.Middleware {
	return Middleware(&Annotation{CheckLogin: true})
}

// CheckRoleMiddleware is an alias of CheckRole.
// CheckRoleMiddleware 为 CheckRole 的别名。
func CheckRoleMiddleware(roles ...string) rest.Middleware { return CheckRole(roles...) }

// CheckPermissionMiddleware is an alias of CheckPermission.
// CheckPermissionMiddleware 为 CheckPermission 的别名。
func CheckPermissionMiddleware(perms ...string) rest.Middleware { return CheckPermission(perms...) }

// CheckDisableMiddleware is an alias of CheckDisable.
// CheckDisableMiddleware 为 CheckDisable 的别名。
func CheckDisableMiddleware() rest.Middleware { return CheckDisable() }

// IgnoreMiddleware is an alias of Ignore.
// IgnoreMiddleware 为 Ignore 的别名。
func IgnoreMiddleware() rest.Middleware { return Ignore() }

// ProcessStructAnnotations is a placeholder aligned with Gin (returns empty annotation).
// ProcessStructAnnotations 与 Gin 一致的占位实现（返回空注解）。
func ProcessStructAnnotations(_ any) http.HandlerFunc {
	return GetHandler(nil, &Annotation{})
}
