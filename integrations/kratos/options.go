package kratos

import (
	"context"
	"github.com/sa-tokens/sa-token-go/core/httpx"

	"github.com/go-kratos/kratos/v2/errors"
	"github.com/sa-tokens/sa-token-go/core"
)

// PluginOptions 认证引擎配置选项
type PluginOptions struct {
	// SkipOperations 跳过认证的operations（支持通配符）
	SkipOperations []string

	// DefaultRequireLogin 默认是否需要登录（如果没有匹配的规则，使用此默认值）
	DefaultRequireLogin bool

	// ErrorHandler 自定义错误处理器
	ErrorHandler func(ctx context.Context, err error) error
}

// defaultPluginOptions 返回默认配置
func defaultPluginOptions() *PluginOptions {
	return &PluginOptions{
		SkipOperations:      []string{},
		DefaultRequireLogin: false,
		ErrorHandler:        defaultErrorHandler,
	}
}

// defaultErrorHandler turns err into a kratos error with the matching status.
// defaultErrorHandler 把 err 转成带对应状态码的 kratos 错误。
func defaultErrorHandler(_ context.Context, err error) error {
	d := httpx.Deny(err)
	return errors.Errorf(d.Status, getReasonFromCode(d.Code), "%s", d.Message)
}

// ========== Option模式 ==========

// Option 配置函数
type Option func(*PluginOptions)

// WithSkipOperations 设置跳过的operations
func WithSkipOperations(operations ...string) Option {
	return func(o *PluginOptions) {
		o.SkipOperations = append(o.SkipOperations, operations...)
	}
}

// WithDefaultRequireLogin 设置默认是否需要登录
func WithDefaultRequireLogin(require bool) Option {
	return func(o *PluginOptions) {
		o.DefaultRequireLogin = require
	}
}

// WithErrorHandler 设置自定义错误处理器
func WithErrorHandler(handler func(ctx context.Context, err error) error) Option {
	return func(o *PluginOptions) {
		o.ErrorHandler = handler
	}
}

func getReasonFromCode(code int) string {
	switch code {
	case core.CodeNotLogin:
		return "UNAUTHORIZED"
	case core.CodePermissionDenied:
		return "FORBIDDEN"
	case core.CodeBadRequest:
		return "BAD_REQUEST"
	case core.CodeNotFound:
		return "NOT_FOUND"
	case core.CodeServerError:
		return "INTERNAL_SERVER_ERROR"
	default:
		return "INTERNAL_SERVER_ERROR"
	}
}
