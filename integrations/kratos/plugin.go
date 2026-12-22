package kratos

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/go-kratos/kratos/v2/middleware"
	"github.com/go-kratos/kratos/v2/transport"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Plugin 认证引擎
type Plugin struct {
	err     error // invalid rules | 无效规则
	manager *core.Manager
	rules   []Rule
	options *PluginOptions
}

// Rule 认证规则
type Rule struct {
	// Matcher operation匹配器
	Matcher OperationMatcher
	// Checkers 检查器链
	Checkers []Checker
	// Priority 规则优先级（数字越大优先级越高，默认0）
	Priority int
}

// NewPlugin 创建认证插件
func NewPlugin(manager *core.Manager, opts ...*PluginOptions) *Plugin {
	plugin := &Plugin{
		manager: manager,
		rules:   make([]Rule, 0),
	}

	if len(opts) > 0 && opts[0] != nil {
		plugin.options = opts[0]
	} else {
		plugin.options = defaultPluginOptions()
	}

	return plugin
}

const satokenTokenCtxKey = "satoken_token"

// TokenInterceptor 将解析到的 token 放入 context.Context，供下游读取
func (e *Plugin) TokenInterceptor() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (any, error) {
			tok := core.ReadTokenFromRequest(NewKratosContext(ctx), e.manager)
			ctx = context.WithValue(ctx, satokenTokenCtxKey, tok)
			return handler(ctx, req)
		}
	}
}

// Err reports rules that could not be built; check it at startup.
// Err 返回构建失败的规则，应在启动时检查。
func (e *Plugin) Err() error {
	return e.err
}

// Server 返回Kratos中间件
func (e *Plugin) Server() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (reply any, err error) {
			info, ok := transport.FromServerContext(ctx)
			if !ok {
				return handler(ctx, req)
			}

			kratosContext := NewKratosContext(ctx)
			saCtx := core.NewContext(kratosContext, e.manager)
			operation := info.Operation()

			if e.shouldSkip(operation) {
				return handler(ctx, req)
			}

			// A bad rule may have been meant to protect this operation.
			// 写错的规则可能本来要保护这个接口。
			if e.err != nil {
				return nil, e.options.ErrorHandler(ctx, e.err)
			}

			// Every matching rule applies, so a broad rule cannot replace a
			// stricter one.
			// 所有匹配的规则都要通过，宽泛的规则无法顶替更严格的规则。
			rules := e.matchingRules(operation)

			if len(rules) == 0 {
				if e.options.DefaultRequireLogin {
					if !saCtx.IsLogin() {
						return nil, e.options.ErrorHandler(ctx, core.ErrNotLogin)
					}
				}
				ctx = context.WithValue(ctx, "satoken", saCtx)
				if e.options.DefaultRequireLogin {
					if id, err := saCtx.GetLoginID(); err == nil {
						ctx = stputil.NewContext(ctx, id)
					}
				}
				return handler(ctx, req)
			}

			loginID, err := saCtx.GetLoginID()
			if err != nil {
				return nil, e.options.ErrorHandler(ctx, core.ErrNotLogin)
			}

			for _, rule := range rules {
				for _, checker := range rule.Checkers {
					if err := checker.Check(ctx, e.manager, loginID); err != nil {
						return nil, e.options.ErrorHandler(ctx, err)
					}
				}
			}

			ctx = context.WithValue(ctx, "satoken", saCtx)
			ctx = stputil.NewContext(ctx, loginID)
			return handler(ctx, req)
		}
	}
}

// PathAuthMiddleware 基于路径的鉴权中间件
// 使用 Ant 风格通配符进行路径匹配
func (e *Plugin) PathAuthMiddleware(config *core.PathAuthConfig) middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req any) (reply any, err error) {
			info, ok := transport.FromServerContext(ctx)
			if !ok {
				return handler(ctx, req)
			}

			// 获取实际的 HTTP 路径
			var path string
			if htr, ok := info.(interface{ Request() *http.Request }); ok {
				path = htr.Request().URL.Path
			} else {
				// 如果无法获取路径，使用 operation 作为后备
				path = info.Operation()
			}

			// 获取 token
			kratosContext := NewKratosContext(ctx)
			saCtx := core.NewContext(kratosContext, e.manager)
			token := saCtx.GetTokenValue()

			// 处理路径鉴权
			result := core.ProcessAuth(ctx, path, token, config, e.manager)

			if result.ShouldReject() {
				return nil, e.options.ErrorHandler(ctx, core.NewPathAuthRequiredError(path))
			}

			// 如果 token 有效，将相关信息存储到 context
			if result.IsValid && result.TokenInfo != nil {
				ctx = context.WithValue(ctx, "satoken", saCtx)
				ctx = context.WithValue(ctx, "loginID", result.LoginID())
				ctx = stputil.NewContext(ctx, result.LoginID())
			}

			return handler(ctx, req)
		}
	}
}

// ========== 规则构建器 ==========

// RuleBuilder 规则构建器（链式API）
type RuleBuilder struct {
	plugin   *Plugin
	matcher  OperationMatcher
	checkers []Checker
	priority int
}

// AutoMatcher 匹配指定operation（自动选择matcher类型）
func (e *Plugin) AutoMatcher(pattern string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  newPatternMatcher(pattern),
		checkers: make([]Checker, 0),
		priority: 0,
	}
}

// ExactMatcher 精确匹配
func (e *Plugin) ExactMatcher(operation string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &ExactMatcher{operation: operation},
		checkers: make([]Checker, 0),
	}
}

// PrefixMatcher 前缀匹配
func (e *Plugin) PrefixMatcher(prefix string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &PrefixMatcher{prefix: prefix},
		checkers: make([]Checker, 0),
	}
}

// SuffixMatcher 后缀匹配
func (e *Plugin) SuffixMatcher(suffix string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &SuffixMatcher{suffix: suffix},
		checkers: make([]Checker, 0),
	}
}

// PatternMatcher 通配符匹配
func (e *Plugin) PatternMatcher(pattern string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &WildcardMatcher{pattern: pattern},
		checkers: make([]Checker, 0),
	}
}

// RegexMatcher 正则匹配。表达式无效时记录错误：见 Err，中间件会拒绝请求。
// RegexMatcher matches by regular expression. An invalid one is recorded: see
// Err; the middleware then refuses requests.
func (e *Plugin) RegexMatcher(regex string) *RuleBuilder {
	if _, err := regexp.Compile(regex); err != nil {
		e.err = errors.Join(e.err, fmt.Errorf("%w: rule regex: %w", core.ErrInvalidConfig, err))
	}
	return &RuleBuilder{
		plugin:   e,
		matcher:  newRegexMatcher(regex),
		checkers: make([]Checker, 0),
	}
}

// ContainsMatcher 包含匹配
func (e *Plugin) ContainsMatcher(substring string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &ContainsMatcher{substring: substring},
		checkers: make([]Checker, 0),
	}
}

// FuncMatcher 自定义匹配函数
func (e *Plugin) FuncMatcher(fn func(operation string) bool, name ...string) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  &FuncMatcher{fn: fn},
		checkers: make([]Checker, 0),
	}
}

// CustomMatcher 使用自定义matcher
func (e *Plugin) CustomMatcher(matcher OperationMatcher) *RuleBuilder {
	return &RuleBuilder{
		plugin:   e,
		matcher:  matcher,
		checkers: make([]Checker, 0),
	}
}

// ========== RuleBuilder 方法 ==========

// RequireLogin 需要登录
func (rb *RuleBuilder) RequireLogin() *RuleBuilder {
	rb.checkers = append(rb.checkers, &LoginChecker{})
	return rb
}

// RequirePermission 需要指定权限
func (rb *RuleBuilder) RequirePermission(permission string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &PermissionChecker{permission: permission})
	return rb
}

// RequirePermissions 需要多个权限（AND逻辑）
func (rb *RuleBuilder) RequirePermissions(permissions ...string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &PermissionsAndChecker{permissions: permissions})
	return rb
}

// RequireAnyPermission 需要任一权限（OR逻辑）
func (rb *RuleBuilder) RequireAnyPermission(permissions ...string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &PermissionsOrChecker{permissions: permissions})
	return rb
}

// RequireRole 需要指定角色
func (rb *RuleBuilder) RequireRole(role string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &RoleChecker{role: role})
	return rb
}

// RequireRoles 需要多个角色（AND逻辑）
func (rb *RuleBuilder) RequireRoles(roles ...string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &RolesAndChecker{roles: roles})
	return rb
}

// RequireAnyRole 需要任一角色（OR逻辑）
func (rb *RuleBuilder) RequireAnyRole(roles ...string) *RuleBuilder {
	rb.checkers = append(rb.checkers, &RolesOrChecker{roles: roles})
	return rb
}

// CheckNotDisabled 检查账号未被封禁
func (rb *RuleBuilder) CheckNotDisabled() *RuleBuilder {
	rb.checkers = append(rb.checkers, &DisableChecker{})
	return rb
}

// CustomCheck 自定义检查
func (rb *RuleBuilder) CustomCheck(fn func(ctx context.Context, manager *core.Manager, loginID string) error) *RuleBuilder {
	rb.checkers = append(rb.checkers, &CustomChecker{fn: fn})
	return rb
}

// AddChecker 添加自定义checker
func (rb *RuleBuilder) AddChecker(checker Checker) *RuleBuilder {
	rb.checkers = append(rb.checkers, checker)
	return rb
}

// WithPriority 设置优先级
func (rb *RuleBuilder) WithPriority(priority int) *RuleBuilder {
	rb.priority = priority
	return rb
}

// Build 构建规则并添加到引擎
func (rb *RuleBuilder) Build() *Plugin {
	rule := Rule{
		Matcher:  rb.matcher,
		Checkers: rb.checkers,
		Priority: rb.priority,
	}
	rb.plugin.addRule(rule)
	return rb.plugin
}

// ========== Plugin便捷方法 ==========

// Skip 跳过指定operations
func (e *Plugin) Skip(operations ...string) *Plugin {
	e.options.SkipOperations = append(e.options.SkipOperations, operations...)
	return e
}

// DefaultRequireLogin 设置默认需要登录
func (e *Plugin) DefaultRequireLogin(require bool) *Plugin {
	e.options.DefaultRequireLogin = require
	return e
}

// SetErrorHandler 设置错误处理器
func (e *Plugin) SetErrorHandler(handler func(ctx context.Context, err error) error) *Plugin {
	e.options.ErrorHandler = handler
	return e
}

// AddRule 直接添加规则
func (e *Plugin) AddRule(rule Rule) *Plugin {
	e.addRule(rule)
	return e
}

// AddRules 批量添加规则
func (e *Plugin) AddRules(rules ...Rule) *Plugin {
	for _, rule := range rules {
		e.addRule(rule)
	}
	return e
}

// ========== 内部方法 ==========

func (e *Plugin) shouldSkip(operation string) bool {
	for _, pattern := range e.options.SkipOperations {
		if matchPattern(pattern, operation) {
			return true
		}
	}
	return false
}

// matchingRules returns every rule that matches, highest priority first; rules
// of equal priority keep their registration order.
// matchingRules 返回所有匹配的规则，按优先级降序；优先级相同的保持注册顺序。
func (e *Plugin) matchingRules(operation string) []Rule {
	var matched []Rule
	for _, rule := range e.rules {
		if rule.Matcher.Match(operation) {
			matched = append(matched, rule)
		}
	}
	slices.SortStableFunc(matched, func(a, b Rule) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	return matched
}

func (e *Plugin) addRule(rule Rule) {
	e.rules = append(e.rules, rule)
}

// GetTokenFromCtx 从 Kratos 处理链的 context 中读取 TokenInterceptor 写入的 token
func GetTokenFromCtx(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(satokenTokenCtxKey); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func matchPattern(pattern, str string) bool {
	// 完全匹配
	if pattern == str {
		return true
	}

	// 通配符 *
	if pattern == "*" {
		return true
	}

	// 前缀匹配 prefix*
	if before, ok := strings.CutSuffix(pattern, "*"); ok {
		prefix := before
		return strings.HasPrefix(str, prefix)
	}

	// 后缀匹配 *suffix
	if after, ok := strings.CutPrefix(pattern, "*"); ok {
		suffix := after
		return strings.HasSuffix(str, suffix)
	}

	// 通配符匹配
	if strings.Contains(pattern, "*") || strings.Contains(pattern, "?") {
		return wildcardMatch(pattern, str)
	}

	return false
}
