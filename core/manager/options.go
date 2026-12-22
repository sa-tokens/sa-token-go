package manager

import (
	"log/slog"

	"github.com/sa-tokens/sa-token-go/core/config"
)

// Option configures a Manager built by New.
// Option 用于配置 New 创建的 Manager。
type Option func(*options)

type options struct {
	config       *config.Config
	stpInterface StpInterface
	logger       *slog.Logger
}

// WithConfig sets the configuration; config.DefaultConfig is used when omitted.
// WithConfig 设置配置；不传则使用 config.DefaultConfig。
func WithConfig(cfg *config.Config) Option {
	return func(o *options) { o.config = cfg }
}

// WithStpInterface sets the permission data source of this Manager only.
// WithStpInterface 设置权限数据源，仅对当前 Manager 生效。
func WithStpInterface(src StpInterface) Option {
	return func(o *options) { o.stpInterface = src }
}

// WithLogger sets the logger; logs are discarded when omitted.
// WithLogger 设置日志器；不传则丢弃日志。
func WithLogger(l *slog.Logger) Option {
	return func(o *options) { o.logger = l }
}
