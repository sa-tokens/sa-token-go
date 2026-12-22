package manager

import (
	"context"
	"errors"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/internal/auth"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/security"
)

// refreshSessions runs a token refresh through the normal login and logout, so
// that bans, login limits and events apply to it.
// refreshSessions 让令牌刷新走正常的登录与登出流程，封禁、登录数限制和事件因此同样生效。
type refreshSessions struct{ m *Manager }

var _ security.Sessions = refreshSessions{}

// Issue implements security.Sessions: a sign-in of its own with a short,
// non-renewed token.
// Issue 实现 security.Sessions：独立的一次登录，令牌短期且不续期。
func (r refreshSessions) Issue(ctx context.Context, loginID, device string) (string, error) {
	// Not shared: revoking one sign-in must not leave another's refresh token
	// bound to it.
	// 不复用：撤销一次登录时，不能让另一次登录的刷新令牌绑在同一个访问令牌上。
	return r.m.login(ctx, auth.LoginParams{
		LoginID:    loginID,
		Device:     device,
		Fresh:      true,
		Bound:      true,
		SessionTTL: r.m.config.RefreshTTL(),
	})
}

// Reissue implements security.Sessions | 实现 security.Sessions
func (r refreshSessions) Reissue(ctx context.Context, loginID, device, old string) (string, error) {
	return r.m.auth.Rotate(ctx, loginID, device, old)
}

// Revoke implements security.Sessions | 实现 security.Sessions
func (r refreshSessions) Revoke(ctx context.Context, accessToken string) error {
	err := r.m.auth.Revoke(ctx, accessToken, false, listener.EventLogout)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil
	}
	return err
}
