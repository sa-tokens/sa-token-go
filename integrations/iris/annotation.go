package iris

import (
	"reflect"

	irisfw "github.com/kataras/iris/v12"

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
func GetHandler(handler any, annotations ...*Annotation) irisfw.Handler {
	return annotationHandler(stputil.GetManager, handler, annotations...)
}

// GetHandler wraps a handler with annotation checks against the Manager of the
// plugin, for applications with more than one account system.
// GetHandler 用插件自己的 Manager 做注解校验，供多账号体系使用。
func (p *Plugin) GetHandler(handler any, annotations ...*Annotation) irisfw.Handler {
	return annotationHandler(func() *core.Manager { return p.manager }, handler, annotations...)
}

// annotationHandler builds the handler; manager is resolved per request, so the
// default Manager may be installed after the routes.
// annotationHandler 构造处理器；manager 在每次请求时取值，默认 Manager 可以晚于路由注册安装。
func annotationHandler(manager func() *core.Manager, handler any, annotations ...*Annotation) irisfw.Handler {
	ann := firstAnnotation(annotations)
	invalid := invalidAnnotation(ann)

	return func(c irisfw.Context) {
		if invalid != nil {
			writeDecision(c, *invalid)
			c.StopExecution()
			return
		}
		d := httpx.Check(NewIrisContext(c), manager(), ann)
		if !d.Allow {
			writeDecision(c, d)
			c.StopExecution()
			return
		}
		c.ResetRequest(c.Request().WithContext(stputil.NewContext(c.Request().Context(), d.LoginID)))
		if callHandler(handler, c) {
			return
		}
		c.Next()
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

// callHandler supports both a direct function value and a reflect-callable function whose
// single argument is assignable to irisfw.Context.
// Returns true when executed; false when handler is not callable, in which case callers
// should fall back to c.Next().
// callHandler 兼容直接函数与反射可调用入参的两种形态。
// 返回 true 表示已执行；false 表示 handler 不可调用，调用方应走 c.Next()。
func callHandler(handler any, c irisfw.Context) bool {
	if handler == nil {
		return false
	}
	if h, ok := handler.(func(irisfw.Context)); ok {
		if h == nil {
			return false
		}
		h(c)
		return true
	}

	hv := reflect.ValueOf(handler)
	if hv.Kind() != reflect.Func || hv.IsNil() || hv.Type().NumIn() != 1 {
		return false
	}
	argType := hv.Type().In(0)
	if !argType.AssignableTo(reflect.TypeFor[irisfw.Context]()) {
		return false
	}
	hv.Call([]reflect.Value{reflect.ValueOf(c)})
	return true
}

// ===== Decorators: single-responsibility shortcuts | 装饰器：单一职责的快捷工厂 =====

// CheckLogin only checks login state. | CheckLogin 仅校验登录态。
func CheckLogin() irisfw.Handler { return GetHandler(nil, &Annotation{CheckLogin: true}) }

// CheckRole checks roles with OR semantics. | CheckRole OR 语义校验角色。
func CheckRole(roles ...string) irisfw.Handler {
	return GetHandler(nil, &Annotation{CheckRole: roles})
}

// CheckPermission checks permissions with OR semantics. | CheckPermission OR 语义校验权限。
func CheckPermission(perms ...string) irisfw.Handler {
	return GetHandler(nil, &Annotation{CheckPermission: perms})
}

// CheckDisable checks whether the account is disabled. | CheckDisable 校验账号是否被封禁。
func CheckDisable() irisfw.Handler { return GetHandler(nil, &Annotation{CheckDisable: true}) }

// Ignore explicitly skips authentication, typically used for whitelisted routes.
// Ignore 显式跳过鉴权，常用于白名单路由。
func Ignore() irisfw.Handler { return GetHandler(nil, &Annotation{Ignore: true}) }

// WithAnnotation uses a custom annotation. | WithAnnotation 使用自定义注解。
func WithAnnotation(ann *Annotation) irisfw.Handler { return GetHandler(nil, ann) }

// Middleware is the middleware form of GetHandler | GetHandler 的中间件形式
func Middleware(annotations ...*Annotation) irisfw.Handler {
	return GetHandler(nil, annotations...)
}

// HandlerWithAnnotations bundles an annotation set with a handler so that route tables
// can construct them uniformly.
// HandlerWithAnnotations 注解 + handler 的封装，便于路由表统一构造。
type HandlerWithAnnotations struct {
	Handler     any
	Annotations []*Annotation
}

// NewHandlerWithAnnotations constructs a HandlerWithAnnotations.
// NewHandlerWithAnnotations 构造 HandlerWithAnnotations。
func NewHandlerWithAnnotations(handler any, annotations ...*Annotation) *HandlerWithAnnotations {
	return &HandlerWithAnnotations{Handler: handler, Annotations: annotations}
}

// ToIrisHandler converts the bundle into an Iris Handler.
// ToIrisHandler 转换为 Iris Handler。
func (h *HandlerWithAnnotations) ToIrisHandler() irisfw.Handler {
	return GetHandler(h.Handler, h.Annotations...)
}

// Deprecated: ProcessStructAnnotations is currently a stub that does NOT actually
// parse method-level annotation tags. Its behavior matches the same-named API in
// gin/hertz; kept only for compile-time compatibility. Production code should use
// GetHandler / WithAnnotation directly.
//
// Deprecated: ProcessStructAnnotations 当前为占位实现，未真正解析结构体方法上的注解。
// 与 gin/hertz 同名 API 行为一致，保留仅为编译期兼容；
// 生产代码请直接使用 GetHandler / WithAnnotation。
func ProcessStructAnnotations(handler any) irisfw.Handler {
	handlerValue := reflect.ValueOf(handler)
	handlerType := reflect.TypeOf(handler)
	if handlerType != nil && handlerType.Kind() == reflect.Pointer {
		handlerType = handlerType.Elem()
	}
	ann := parseMethodAnnotation(handlerType)
	return GetHandler(func(c irisfw.Context) {
		handlerValue.MethodByName("ServeHTTP").Call([]reflect.Value{reflect.ValueOf(c)})
	}, ann)
}

// Deprecated: parseMethodAnnotation is a stub that always returns an empty Annotation.
// Deprecated: parseMethodAnnotation 是占位实现，始终返回空 Annotation。
func parseMethodAnnotation(_ reflect.Type) *Annotation { return &Annotation{} }
