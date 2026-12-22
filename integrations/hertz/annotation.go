package hertz

import (
	"context"
	"reflect"

	"github.com/cloudwego/hertz/pkg/app"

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

// GetHandler wraps a handler with annotation checks against the default Manager.
// GetHandler 用默认 Manager 为处理器加上注解校验。
func GetHandler(handler any, annotations ...*Annotation) app.HandlerFunc {
	return annotationHandler(stputil.GetManager, handler, annotations...)
}

// GetHandler wraps a handler with annotation checks against the Manager of the
// plugin, for applications with more than one account system.
// GetHandler 用插件自己的 Manager 做注解校验，供多账号体系使用。
func (p *Plugin) GetHandler(handler any, annotations ...*Annotation) app.HandlerFunc {
	return annotationHandler(func() *core.Manager { return p.manager }, handler, annotations...)
}

// annotationHandler builds the handler; manager is resolved per request, so the
// default Manager may be installed after the routes.
// annotationHandler 构造处理器；manager 在每次请求时取值，默认 Manager 可以晚于路由注册安装。
func annotationHandler(manager func() *core.Manager, handler any, annotations ...*Annotation) app.HandlerFunc {
	ann := firstAnnotation(annotations)
	return func(ctx context.Context, c *app.RequestContext) {
		d := httpx.Check(NewHertzContext(ctx, c), manager(), ann)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		ctx = stputil.NewContext(ctx, d.LoginID)
		if callHandler(handler, ctx, c) {
			return
		}
		c.Next(ctx)
	}
}

// firstAnnotation returns the first annotation, or nil | 返回第一个注解，没有则为 nil
func firstAnnotation(annotations []*Annotation) *Annotation {
	if len(annotations) == 0 {
		return nil
	}
	return annotations[0]
}

func callHandler(handler any, ctx context.Context, c *app.RequestContext) bool {
	if handler == nil {
		return false
	}

	switch h := handler.(type) {
	case func(*app.RequestContext):
		if h == nil {
			return false
		}
		h(c)
		return true
	case app.HandlerFunc:
		if h == nil {
			return false
		}
		h(ctx, c)
		return true
	}

	hv := reflect.ValueOf(handler)
	if hv.Kind() != reflect.Func || hv.IsNil() || hv.Type().NumIn() != 1 {
		return false
	}

	argType := hv.Type().In(0)
	if !argType.AssignableTo(reflect.TypeOf(c)) {
		return false
	}

	hv.Call([]reflect.Value{reflect.ValueOf(c)})
	return true
}

// Decorator functions | 装饰器函数

// CheckLogin decorator for login checking | 检查登录装饰器
func CheckLogin() app.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckLogin: true})
}

// CheckRole decorator for role checking | 检查角色装饰器
func CheckRole(roles ...string) app.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckRole: roles})
}

// CheckPermission decorator for permission checking | 检查权限装饰器
func CheckPermission(perms ...string) app.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckPermission: perms})
}

// CheckDisable decorator for checking if account is disabled | 检查是否被封禁装饰器
func CheckDisable() app.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckDisable: true})
}

// Ignore decorator to ignore authentication | 忽略认证装饰器
func Ignore() app.HandlerFunc {
	return GetHandler(nil, &Annotation{Ignore: true})
}

// WithAnnotation decorator with custom annotation | 使用自定义注解装饰器
func WithAnnotation(ann *Annotation) app.HandlerFunc {
	return GetHandler(nil, ann)
}

// ProcessStructAnnotations processes annotations on struct tags | 处理结构体上的注解标签
func ProcessStructAnnotations(handler any) app.HandlerFunc {
	handlerValue := reflect.ValueOf(handler)
	handlerType := reflect.TypeOf(handler)

	// Find method name, usually the last path segment | 查找方法名，通常是最后一个路径段
	methodName := "unknown"
	if handlerType.Kind() == reflect.Pointer {
		handlerType = handlerType.Elem()
	}
	if handlerType.Kind() == reflect.Struct {
		methodName = handlerType.Name()
	}

	// Parse method annotations | 解析方法上的注解标签
	ann := parseMethodAnnotation(handlerType, methodName)

	return GetHandler(func(c *app.RequestContext) {
		handlerValue.MethodByName("ServeHTTP").Call([]reflect.Value{reflect.ValueOf(c)})
	}, ann)
}

// parseMethodAnnotation parses method annotations | 解析方法注解
func parseMethodAnnotation(t reflect.Type, methodName string) *Annotation {
	// Simplified implementation, returns empty annotation | 简化实现，直接返回空注解
	return &Annotation{}
}

// HandlerWithAnnotations 带注解的处理器包装器
type HandlerWithAnnotations struct {
	Handler     any
	Annotations []*Annotation
}

// NewHandlerWithAnnotations 创建带注解的处理器
func NewHandlerWithAnnotations(handler any, annotations ...*Annotation) *HandlerWithAnnotations {
	return &HandlerWithAnnotations{
		Handler:     handler,
		Annotations: annotations,
	}
}

// ToGinHandler 转换为Gin处理器
func (h *HandlerWithAnnotations) ToGinHandler() app.HandlerFunc {
	return GetHandler(h.Handler, h.Annotations...)
}

// Middleware is the middleware form of GetHandler | GetHandler 的中间件形式
func Middleware(annotations ...*Annotation) app.HandlerFunc {
	return GetHandler(nil, annotations...)
}
