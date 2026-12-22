// Package authz answers permission and role questions.
// Package authz 负责权限与角色判断。
package authz

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/session"
)

const (
	// Wildcard matches any permission segment | 匹配任意权限段
	Wildcard = "*"
	// Separator splits a permission into segments | 权限分段符
	Separator = ":"

	// Session keys holding the grants | 存放授权信息的 Session 键
	permissionsKey = "permissions"
	rolesKey       = "roles"
)

// Source supplies grants kept outside the session.
// Source 提供 Session 之外的授权数据。
type Source interface {
	GetPermissionList(loginID, loginType string) []string
	GetRoleList(loginID, loginType string) []string
}

// Service checks the grants of an account.
// Service 校验账号的授权。
type Service struct {
	Session   func(ctx context.Context, loginID string) (*session.Session, error)
	Source    func() Source
	LoginType func() string
	// TTL is the lifetime to store the session with when writing a grant.
	// TTL 是写入授权时 Session 应使用的有效期。
	TTL func(ctx context.Context, loginID string) (time.Duration, error)
}

// SetPermissions stores the permissions of loginID | 保存账号权限
func (s *Service) SetPermissions(ctx context.Context, loginID string, permissions []string) error {
	return s.set(ctx, loginID, permissionsKey, permissions)
}

// SetRoles stores the roles of loginID | 保存账号角色
func (s *Service) SetRoles(ctx context.Context, loginID string, roles []string) error {
	return s.set(ctx, loginID, rolesKey, roles)
}

func (s *Service) set(ctx context.Context, loginID, key string, values []string) error {
	if err := keys.CheckLoginID(loginID); err != nil {
		return err
	}
	sess, err := s.Session(ctx, loginID)
	if err != nil {
		return err
	}
	ttl, err := s.TTL(ctx, loginID)
	if err != nil {
		return err
	}
	return sess.Set(ctx, key, values, ttl)
}

// Permissions returns the permissions stored in the session | 返回 Session 中保存的权限
func (s *Service) Permissions(ctx context.Context, loginID string) ([]string, error) {
	return s.list(ctx, loginID, permissionsKey)
}

// Roles returns the roles stored in the session | 返回 Session 中保存的角色
func (s *Service) Roles(ctx context.Context, loginID string) ([]string, error) {
	return s.list(ctx, loginID, rolesKey)
}

func (s *Service) list(ctx context.Context, loginID, key string) ([]string, error) {
	sess, err := s.Session(ctx, loginID)
	if err != nil {
		return nil, err
	}
	value, ok := sess.Get(key)
	if !ok {
		return []string{}, nil
	}
	return toStrings(value), nil
}

// HasPermission reports whether loginID holds permission, honouring wildcards.
// HasPermission 判断账号是否拥有权限，支持通配符。
func (s *Service) HasPermission(ctx context.Context, loginID, permission string) bool {
	granted, err := s.Permissions(ctx, loginID)
	if err != nil {
		return false
	}
	matches := func(pattern string) bool { return Match(pattern, permission) }
	return slices.ContainsFunc(granted, matches) ||
		slices.ContainsFunc(s.Source().GetPermissionList(loginID, s.LoginType()), matches)
}

// HasRole reports whether loginID holds role | 判断账号是否拥有角色
func (s *Service) HasRole(ctx context.Context, loginID, role string) bool {
	granted, err := s.Roles(ctx, loginID)
	if err != nil {
		return false
	}
	return slices.Contains(granted, role) ||
		slices.Contains(s.Source().GetRoleList(loginID, s.LoginType()), role)
}

// Match reports whether the granted pattern covers permission. "user:*" covers
// every permission under "user:", and "user:*:view" covers one segment.
// Match 判断授权模式是否覆盖权限："user:*" 覆盖 "user:" 下的全部权限，"user:*:view" 覆盖单个分段。
func Match(pattern, permission string) bool {
	if pattern == Wildcard || pattern == permission {
		return true
	}
	if strings.HasSuffix(pattern, Separator+Wildcard) {
		return strings.HasPrefix(permission, strings.TrimSuffix(pattern, Wildcard))
	}
	if !strings.Contains(pattern, Wildcard) {
		return false
	}
	return slices.EqualFunc(strings.Split(pattern, Separator), strings.Split(permission, Separator),
		func(p, got string) bool { return p == Wildcard || p == got })
}

// toStrings accepts both the in-memory and the JSON-decoded form of a list.
// toStrings 同时接受内存中的切片与 JSON 解码后的切片。
func toStrings(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return []string{}
	}
}
