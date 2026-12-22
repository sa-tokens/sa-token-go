package auth

import (
	"context"
	"errors"
	"slices"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/session"
)

// Revoke removes or marks the token, according to event, and announces it. It
// runs to completion even when ctx is cancelled.
// Revoke 按 event 删除或标记 Token 并发出事件。即使 ctx 被取消也会执行到底。
func (s *Service) Revoke(ctx context.Context, tokenValue string, destroySession bool, event listener.Event) error {
	ctx = context.WithoutCancel(ctx)
	tokenValue = s.Strip(tokenValue)
	if tokenValue == "" {
		return nil
	}
	info, err := s.Record(ctx, tokenValue)
	if err != nil {
		// An expired access token may still have a refresh token.
		// 访问令牌过期后刷新令牌可能还在。
		if errors.Is(err, adapter.ErrNotFound) && s.OnRevoke != nil {
			// Its failure is returned alone: joined with ErrNotFound it would be
			// taken for "already revoked" and lost.
			// 它的失败单独返回：与 ErrNotFound 合并会被当作「已撤销」而丢失。
			if hookErr := s.OnRevoke(ctx, tokenValue); hookErr != nil {
				return hookErr
			}
		}
		return err
	}

	tokenKey := layout.Token(tokenValue)
	mappings := []string{layout.Renew(tokenValue), layout.Active(tokenValue)}
	var failures []error

	// The account key may already point at a newer token of the same device.
	// 账号键可能已经指向同一设备上更新的 Token。
	accountKey := layout.Account(info.LoginID, info.Device)
	switch current, err := s.Store.Get(ctx, accountKey); {
	case errors.Is(err, adapter.ErrNotFound):
	case err != nil:
		failures = append(failures, err)
	case current == tokenValue:
		mappings = append(mappings, accountKey)
	}

	// taken reports that the record vanished under us: Rotate or another sign-out
	// has it, so this call must not claim to have signed anything out.
	// taken 表示记录在执行中消失：已被 Rotate 或另一次下线取走，本次调用不能宣称已下线。
	var taken error
	switch event {
	case listener.EventKickout:
		// The marker keeps the TTL, so the client learns why it was signed out.
		// 标记保留原 TTL，让客户端知道自己为何下线。
		failures = append(failures,
			s.Store.SetKeepTTL(ctx, tokenKey, string(TokenStateKickout)),
			s.Store.Delete(ctx, mappings...),
			s.DeleteTokenSession(ctx, tokenValue))
	case listener.EventReplaced:
		failures = append(failures,
			s.Store.SetKeepTTL(ctx, tokenKey, string(TokenStateReplaced)),
			s.Store.Delete(ctx, mappings...),
			s.DeleteTokenSession(ctx, tokenValue))
	default:
		if event != listener.EventLogout || !s.Config.IsLogoutKeepTokenSession {
			failures = append(failures, s.DeleteTokenSession(ctx, tokenValue))
		}
		if _, err := s.Store.GetDel(ctx, tokenKey); errors.Is(err, adapter.ErrNotFound) {
			taken = err
		} else {
			failures = append(failures, err)
		}
		failures = append(failures, s.Store.Delete(ctx, mappings...))
		if destroySession {
			failures = append(failures, session.NewSession(info.LoginID, s.Storage, s.Prefix).Destroy(ctx))
		}
	}

	if s.OnRevoke != nil {
		failures = append(failures, s.OnRevoke(ctx, tokenValue))
	}

	// A token that may still work must not be reported as revoked.
	// Token 可能仍然可用时，不能报告为撤销成功。
	if err := errors.Join(failures...); err != nil {
		return err
	}
	if taken != nil {
		return taken
	}
	// Leave the index last, so that a failed revocation can be retried.
	// 最后才移出索引，撤销失败时还能重试。
	if err := s.Store.RemoveMembers(ctx, layout.Terminal(info.LoginID), tokenValue); err != nil {
		return err
	}

	s.Events.Trigger(&listener.EventData{
		Event:   event,
		LoginID: info.LoginID,
		Token:   tokenValue,
		Device:  info.Device,
	})
	return nil
}

// RevokeDevice revokes every token of one device; a device that is not signed in
// is not an error. It reads the index and the account key, and does not scan.
// RevokeDevice 撤销某设备的全部 Token；设备未登录不算错误。只读索引和账号键，不做扫描。
func (s *Service) RevokeDevice(ctx context.Context, loginID, device string, event listener.Event) error {
	indexed, _, err := s.indexed(ctx, loginID)
	if err != nil {
		return err
	}
	var targets []string
	for _, t := range indexed {
		if t.info.Device == device {
			targets = append(targets, t.token)
		}
	}
	// Tokens issued before the index existed are only known to the account key.
	// 索引出现之前签发的 Token 只记录在账号键里。
	current, err := s.Store.Get(ctx, layout.Account(loginID, device))
	switch {
	case err == nil && !slices.Contains(targets, current):
		targets = append(targets, current)
	case err != nil && !errors.Is(err, adapter.ErrNotFound):
		return err
	}

	var failures []error
	for _, tokenValue := range targets {
		failures = append(failures, s.RevokeListed(ctx, loginID, device, tokenValue, false, event))
	}
	return errors.Join(failures...)
}

// RevokeListed revokes a token found in the account's index or account keys. One
// whose record has already expired counts as revoked, and the leftovers are
// removed.
// RevokeListed 撤销从账号索引或账号键中查到的 Token。记录已过期的视为已撤销，并清掉残留。
func (s *Service) RevokeListed(ctx context.Context, loginID, device, tokenValue string, destroySession bool, event listener.Event) error {
	err := s.Revoke(ctx, tokenValue, destroySession, event)
	if !errors.Is(err, adapter.ErrNotFound) {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	if device != "" {
		key := layout.Account(loginID, device)
		if current, err := s.Store.Get(ctx, key); err == nil && current == tokenValue {
			if err := s.Store.Delete(ctx, key); err != nil {
				return err
			}
		}
	}
	return s.Store.RemoveMembers(ctx, layout.Terminal(loginID), tokenValue)
}
