package gin

import (
	"reflect"

	ginfw "github.com/gin-gonic/gin"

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
func GetHandler(handler any, annotations ...*Annotation) ginfw.HandlerFunc {
	return annotationHandler(stputil.GetManager, handler, annotations...)
}

// GetHandler wraps a handler with annotation checks against the Manager of the
// plugin, for applications with more than one account system.
// GetHandler 用插件自己的 Manager 做注解校验，供多账号体系使用。
func (p *Plugin) GetHandler(handler any, annotations ...*Annotation) ginfw.HandlerFunc {
	return annotationHandler(func() *core.Manager { return p.manager }, handler, annotations...)
}

// annotationHandler builds the handler; manager is resolved per request, so the
// default Manager may be installed after the routes.
// annotationHandler 构造处理器；manager 在每次请求时取值，默认 Manager 可以晚于路由注册安装。
func annotationHandler(manager func() *core.Manager, handler any, annotations ...*Annotation) ginfw.HandlerFunc {
	ann := firstAnnotation(annotations)
	return func(c *ginfw.Context) {
		d := httpx.Check(NewGinContext(c), manager(), ann)
		if !d.Allow {
			writeDecision(c, d)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(stputil.NewContext(c.Request.Context(), d.LoginID))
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

// callHandler invokes handler if it is a Gin handler func; returns whether it ran.
// callHandler 若 handler 可调用则执行并返回 true。
func callHandler(handler any, c *ginfw.Context) bool {
	if handler == nil {
		return false
	}

	switch h := handler.(type) {
	case func(*ginfw.Context):
		if h == nil {
			return false
		}
		h(c)
		return true
	case ginfw.HandlerFunc:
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
	if !argType.AssignableTo(reflect.TypeOf(c)) {
		return false
	}

	hv.Call([]reflect.Value{reflect.ValueOf(c)})
	return true
}

// Decorator functions | 装饰器函数

// CheckLogin requires login (non-Ignore paths already enforce login).
// CheckLogin 检查登录装饰器（非 Ignore 路径本就会强制登录）。
func CheckLogin() ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckLogin: true})
}

// CheckRole requires any of the given roles (OR within list).
// CheckRole 检查角色（变参 OR）。
func CheckRole(roles ...string) ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckRole: roles})
}

// CheckPermission requires any of the given permissions (OR within list).
// CheckPermission 检查权限（变参 OR）。
func CheckPermission(perms ...string) ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckPermission: perms})
}

// CheckPermissionRoleAnd requires both permission-set and role-set to pass (OR within each set).
// CheckPermissionRoleAnd 权限组与角色组都必须通过（组内仍为 OR）。
func CheckPermissionRoleAnd(permissions, roles []string) ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{
		CheckPermission:            permissions,
		CheckRole:                  roles,
		PermissionAndRoleOperation: core.PermissionAndRoleOperationAND,
	})
}

// CheckPermissionRoleOr requires either permission-set or role-set to pass (OR within each set).
// CheckPermissionRoleOr 权限组或角色组任一通过即可（组内仍为 OR）。
func CheckPermissionRoleOr(permissions, roles []string) ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{
		CheckPermission:            permissions,
		CheckRole:                  roles,
		PermissionAndRoleOperation: core.PermissionAndRoleOperationOR,
	})
}

// CheckDisable rejects disabled accounts | 检查是否被封禁
func CheckDisable() ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{CheckDisable: true})
}

// Ignore skips authentication | 忽略认证
func Ignore() ginfw.HandlerFunc {
	return GetHandler(nil, &Annotation{Ignore: true})
}

// WithAnnotation applies a custom annotation | 使用自定义注解
func WithAnnotation(ann *Annotation) ginfw.HandlerFunc {
	return GetHandler(nil, ann)
}

// ProcessStructAnnotations processes annotations on struct tags (legacy stub behavior kept).
// ProcessStructAnnotations 处理结构体注解（保持原行为）。
func ProcessStructAnnotations(handler any) ginfw.HandlerFunc {
	handlerValue := reflect.ValueOf(handler)
	handlerType := reflect.TypeOf(handler)

	methodName := "unknown"
	if handlerType.Kind() == reflect.Pointer {
		handlerType = handlerType.Elem()
	}
	if handlerType.Kind() == reflect.Struct {
		methodName = handlerType.Name()
	}

	ann := parseMethodAnnotation(handlerType, methodName)

	return GetHandler(func(c *ginfw.Context) {
		handlerValue.MethodByName("ServeHTTP").Call([]reflect.Value{reflect.ValueOf(c)})
	}, ann)
}

func parseMethodAnnotation(t reflect.Type, methodName string) *Annotation {
	return &Annotation{}
}

// HandlerWithAnnotations wraps a handler with annotations | 带注解的处理器包装器
type HandlerWithAnnotations struct {
	Handler     any
	Annotations []*Annotation
}

// NewHandlerWithAnnotations creates a wrapped handler | 创建带注解的处理器
func NewHandlerWithAnnotations(handler any, annotations ...*Annotation) *HandlerWithAnnotations {
	return &HandlerWithAnnotations{
		Handler:     handler,
		Annotations: annotations,
	}
}

// ToGinHandler converts to gin.HandlerFunc | 转换为 Gin 处理器
func (h *HandlerWithAnnotations) ToGinHandler() ginfw.HandlerFunc {
	return GetHandler(h.Handler, h.Annotations...)
}

// Middleware is the middleware form of GetHandler | GetHandler 的中间件形式
func Middleware(annotations ...*Annotation) ginfw.HandlerFunc {
	return GetHandler(nil, annotations...)
}
