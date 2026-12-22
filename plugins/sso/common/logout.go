package common

import (
	"context"
	"errors"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/manager"
)

// LogoutAll signs loginID out on every device, which is what single logout means;
// Manager.Logout covers one device only.
// LogoutAll 让账号在所有设备上下线，这才是单点登出；Manager.Logout 只处理一个设备。
func LogoutAll(ctx context.Context, m *manager.Manager, loginID string) error {
	tokens, err := m.GetTokenValueListByLoginID(ctx, loginID)
	if err != nil {
		return err
	}
	var failures []error
	for _, tokenValue := range tokens {
		// A token that expired in the meantime is already signed out.
		// 期间已过期的 Token 视为已下线。
		if err := m.LogoutByToken(ctx, tokenValue); err != nil && !errors.Is(err, adapter.ErrNotFound) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
