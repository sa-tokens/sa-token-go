package manager

import (
	"context"
	"time"

	"github.com/sa-tokens/sa-token-go/core/internal/auth"
	"github.com/sa-tokens/sa-token-go/core/internal/authz"
	"github.com/sa-tokens/sa-token-go/core/internal/disable"
	"github.com/sa-tokens/sa-token-go/core/internal/renew"
)

// wireServices builds the internal services this Manager delegates to.
// wireServices 组装 Manager 所委托的内部服务。
func (m *Manager) wireServices() {
	m.disabled = &disable.Service{
		Store:  m.store,
		Source: func() disable.Source { return m.stpSource() },
	}
	m.authz = &authz.Service{
		Session:   m.GetSession,
		Source:    func() authz.Source { return m.stpSource() },
		LoginType: m.config.EffectiveLoginType,
		TTL: func(ctx context.Context, loginID string) (time.Duration, error) {
			return m.auth.SessionTTL(ctx, loginID, m.auth.Expiration())
		},
	}
	m.auth = &auth.Service{
		Store:     m.store,
		Storage:   m.storage,
		Prefix:    m.prefix,
		Config:    m.config,
		Generator: m.generator,
		Events:    m.eventManager,
		Renewals:  &renew.Scheduler{Store: m.store, Config: m.config, Pool: m.renewPool},

		Strip:         m.CutTokenPrefix,
		CheckDisabled: m.disabled.Check,
		CreateTokenSession: func(ctx context.Context, tokenValue string) error {
			_, err := m.GetTokenSession(ctx, tokenValue, true)
			return err
		},
		DeleteTokenSession: m.DeleteTokenSession,
	}
}
