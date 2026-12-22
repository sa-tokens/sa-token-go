// Package disable keeps account bans, both plain and tiered per service.
// Package disable 维护账号封禁，包括普通封禁与按 service 分级封禁。
package disable

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
)

const (
	// NotLevel reports that no tiered ban is set | 未设置分级封禁
	NotLevel = -2
	// MinLevel is the lowest tiered ban level | 最小封禁等级
	MinLevel = 1
	// DefaultService is the service used when none is given | 默认的 service
	DefaultService = "login"

	disabledValue = "1"
)

var layout keys.Builder

// Source reports bans decided outside the library.
// Source 返回库外部决定的封禁信息。
type Source interface {
	IsDisabled(loginID, service string) (level int, ttl int64)
}

// Service reads and writes bans.
// Service 读写封禁记录。
type Service struct {
	Store  *store.Store
	Source func() Source
}

// Ban disables loginID for duration | 按时长封禁账号
func (s *Service) Ban(ctx context.Context, loginID string, duration time.Duration) error {
	return s.Store.Set(ctx, layout.Disable(loginID), disabledValue, duration)
}

// Untie lifts the ban of loginID | 解除账号封禁
func (s *Service) Untie(ctx context.Context, loginID string) error {
	return s.Store.Delete(ctx, layout.Disable(loginID))
}

// IsDisabled reports whether loginID is banned for the default service. A ban
// that cannot be read counts as one.
// IsDisabled 判断账号在默认 service 上是否被封禁；读不到封禁记录时按已封禁处理。
func (s *Service) IsDisabled(ctx context.Context, loginID string) bool {
	return s.Check(ctx, loginID) != nil
}

// Check returns nil when loginID may sign in, ErrAccountDisabled when it is
// banned, and the storage error when that cannot be told.
// Check 在账号可登录时返回 nil，被封禁时返回 ErrAccountDisabled，无法判断时返回存储错误。
func (s *Service) Check(ctx context.Context, loginID string) error {
	banned, err := s.Store.Exists(ctx, layout.Disable(loginID))
	if err != nil {
		return err
	}
	if banned {
		return errs.ErrAccountDisabled
	}
	level, err := s.level(ctx, loginID, DefaultService)
	if err != nil {
		return err
	}
	if level != NotLevel {
		return errs.ErrAccountDisabled
	}
	if level, _ := s.Source().IsDisabled(loginID, DefaultService); level != NotLevel && level >= MinLevel {
		return errs.ErrAccountDisabled
	}
	return nil
}

// Key returns the storage key of the plain ban | 返回普通封禁的存储键
func (s *Service) Key(loginID string) string { return layout.Disable(loginID) }

// SetLevel bans loginID for service at level | 按等级封禁指定 service
func (s *Service) SetLevel(ctx context.Context, loginID, service string, level int, duration time.Duration) error {
	if loginID == "" {
		return errs.ErrLoginIDEmpty
	}
	if service == "" {
		service = DefaultService
	}
	if err := keys.CheckLoginID(loginID); err != nil {
		return err
	}
	if err := keys.CheckService(service); err != nil {
		return err
	}
	if level < MinLevel {
		return errs.ErrInvalidDisableLevel
	}
	return s.Store.Set(ctx, layout.DisableService(loginID, service), strconv.Itoa(level), duration)
}

// Level returns the tiered ban level of service, NotLevel when there is none or
// it cannot be read. Use CheckLevel or Reaches to decide on access.
// Level 返回指定 service 的分级封禁等级；不存在或读不到时返回 NotLevel。做放行判断请用 CheckLevel 或 Reaches。
func (s *Service) Level(ctx context.Context, loginID, service string) int {
	level, err := s.level(ctx, loginID, service)
	if err != nil {
		return NotLevel
	}
	return level
}

// level is Level keeping the storage error | level 与 Level 相同但保留存储错误
func (s *Service) level(ctx context.Context, loginID, service string) (int, error) {
	if loginID == "" {
		return NotLevel, nil
	}
	if service == "" {
		service = DefaultService
	}
	str, err := s.Store.Get(ctx, layout.DisableService(loginID, service))
	if errors.Is(err, adapter.ErrNotFound) {
		return NotLevel, nil
	}
	if err != nil {
		return NotLevel, err
	}
	n, err := strconv.Atoi(str)
	if err != nil {
		return NotLevel, nil
	}
	return n, nil
}

// Reaches reports whether the ban of loginID reaches level. An unreadable ban does.
// Reaches 判断封禁是否达到指定等级；读不到时按达到处理。
func (s *Service) Reaches(ctx context.Context, loginID, service string, level int) bool {
	curr, err := s.level(ctx, loginID, service)
	return err != nil || (curr != NotLevel && curr >= level)
}

// CheckLevel fails when the ban of loginID reaches level | 封禁达到指定等级时返回错误
func (s *Service) CheckLevel(ctx context.Context, loginID, service string, level int) error {
	curr, err := s.level(ctx, loginID, service)
	if err != nil {
		return err
	}
	if curr == NotLevel || curr < level {
		return nil
	}
	if service == "" {
		service = DefaultService
	}
	return errs.ErrDisableLevelExceededWithContext(loginID, service, level)
}

// UntieServices lifts the tiered bans of services | 解除指定 service 的分级封禁
func (s *Service) UntieServices(ctx context.Context, loginID string, services ...string) error {
	if loginID == "" {
		return errs.ErrLoginIDEmpty
	}
	if len(services) == 0 {
		return errs.ErrDisableServiceEmpty
	}
	for _, service := range services {
		if err := s.Store.Delete(ctx, layout.DisableService(loginID, service)); err != nil {
			return err
		}
	}
	return nil
}
