package manager

import (
	"context"
	"errors"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

// GetTokenSession loads or optionally creates a Token-Session | 获取 Token-Session
func (m *Manager) GetTokenSession(ctx context.Context, tokenValue string, isCreate bool) (*session.Session, error) {
	tokenValue = m.CutTokenPrefix(tokenValue)
	if tokenValue == "" {
		return nil, errs.ErrTokenSessionTokenEmpty
	}

	sess, err := session.LoadWithKeyPrefix(ctx, tokenValue, m.storage, m.prefix, session.TokenSessionKeyPrefix)
	if err == nil {
		return sess, nil
	}
	if errors.Is(err, session.ErrSessionNotFound) {
		if !isCreate {
			return nil, nil
		}
	} else {
		return nil, err
	}

	// Lookups accept any token so that existing sessions stay reachable; only a
	// new key made from an unverified string is restricted.
	// 查询接受任意 Token，保证存量会话可达；只限制用未经验证的字符串新建键。
	if !keys.ValidToken(tokenValue) && !m.IsLogin(ctx, tokenValue) {
		return nil, errs.ErrTokenSessionInvalidToken
	}

	if m.config.TokenSessionCheckLogin && !m.IsLogin(ctx, tokenValue) {
		return nil, errs.ErrTokenSessionInvalidToken
	}

	lt := m.config.EffectiveLoginType()
	newSess := session.NewTokenSession(tokenValue, m.storage, m.prefix, lt)
	if err := newSess.Persist(ctx, m.auth.Expiration()); err != nil {
		return nil, err
	}
	return newSess, nil
}

// GetAnonTokenSession returns anonymous token session | 匿名 Token-Session
func (m *Manager) GetAnonTokenSession(ctx context.Context, currentToken string, rc adapter.RequestContext) (*session.Session, error) {
	currentToken = m.CutTokenPrefix(currentToken)
	if currentToken != "" {
		if s, err := session.LoadWithKeyPrefix(ctx, currentToken, m.storage, m.prefix, session.TokenSessionKeyPrefix); err == nil {
			return s, nil
		}
		if _, err := m.GetLoginIDNotCheck(ctx, currentToken); err == nil {
			s, err := m.GetTokenSession(ctx, currentToken, true)
			if err != nil {
				return nil, err
			}
			return s, nil
		}
	}

	newTok := utils.RandomString(64)
	if rc != nil {
		rc.Set(m.config.TokenName, newTok)
	}

	lt := m.config.EffectiveLoginType()
	s := session.NewAnonTokenSession(newTok, m.storage, m.prefix, lt)
	if err := s.Persist(ctx, m.auth.Expiration()); err != nil {
		return nil, err
	}
	return s, nil
}

// DeleteTokenSession removes persisted Token-Session | 删除 Token-Session
func (m *Manager) DeleteTokenSession(ctx context.Context, tokenValue string) error {
	tokenValue = m.CutTokenPrefix(tokenValue)
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if tokenValue == "" {
		return nil
	}
	key := layout.Of(session.TokenSessionKeyPrefix, tokenValue)
	return m.store.Delete(ctx, key)
}
