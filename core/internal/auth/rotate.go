package auth

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/session"
)

// Rotate replaces the access token of one sign-in with a new one and keeps what
// belongs to the sign-in: device, remember-me choice and Token-Session. It is
// not a new login, so MaxLoginCount and displacement do not run. A sign-in whose
// access token has expired is resumed through Login. The old token is taken out
// atomically, so of Rotate and a revocation of that token exactly one wins. It
// runs to completion even when ctx is cancelled.
//
// Rotate 为一次登录更换访问令牌，并保留属于这次登录的内容：设备、记住我选项、Token-Session。
// 它不是新登录，不执行 MaxLoginCount 淘汰和顶号。访问令牌已过期的登录通过 Login 延续。
// 旧令牌以原子方式取走，因此 Rotate 与对该令牌的撤销只有一方成功。即使 ctx 被取消也会执行到底。
func (s *Service) Rotate(ctx context.Context, loginID, device, old string) (string, error) {
	ctx = context.WithoutCancel(ctx)
	old = s.Strip(old)
	if err := s.CheckDisabled(ctx, loginID); err != nil {
		return "", err
	}
	info, err := s.Info(ctx, old)
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		return s.resume(ctx, loginID, device, old)
	case err != nil:
		return "", err
	case info.LoginID != loginID || info.Device != device:
		return "", errs.ErrTokenLoginIDMismatch
	}
	if err := s.idle(ctx, old, info); err != nil {
		return "", err
	}

	info, remaining, err := s.takeToken(ctx, old)
	// Gone since the read: it expired, or was signed out. Either way resume, and
	// the caller refuses the result if a sign-out was the reason.
	// 读取之后消失：过期或被登出。都走延续流程，若是登出，调用方会拒绝结果。
	if errors.Is(err, errs.ErrTokenNotFound) {
		return s.resume(ctx, loginID, device, old)
	}
	if err != nil {
		return "", err
	}
	next, err := s.replace(ctx, old, *info)
	if err != nil {
		// Put the old token back so that the caller can try again.
		// 归还旧令牌，调用方可以重试。
		return "", errors.Join(err, s.untake(ctx, old, next, info, remaining))
	}

	// What is left of the old token expires by itself if a delete fails.
	// 删除失败时，旧令牌的残留数据会自行过期。
	_ = s.Store.Delete(ctx, layout.Renew(old), layout.Active(old))
	_ = s.Store.RemoveMembers(ctx, layout.Terminal(loginID), old)

	s.Events.Trigger(&listener.EventData{
		Event:   listener.EventRefresh,
		LoginID: loginID,
		Token:   next,
		Device:  device,
	})
	return next, nil
}

// replace stores a new Bound token that carries on info, the record of old. On
// failure it still returns the token it had generated, for untake to remove.
// replace 保存一个延续 old 记录 info 的新 Bound Token；失败时仍返回已生成的 Token，供 untake 清理。
func (s *Service) replace(ctx context.Context, old string, info TokenInfo) (string, error) {
	ttl := s.Config.RefreshAccessTTL()
	next, err := s.Generator.GenerateWithTTL(info.LoginID, info.Device, ttl)
	if err != nil {
		return "", errs.ErrInvalidTokenDataWrap(err)
	}
	info.Bound = true
	info.Timeout = int64(ttl / time.Second)
	info.ActiveTime = time.Now().Unix()
	record, err := json.Marshal(info)
	if err != nil {
		return next, errs.ErrMarshalTokenInfo(err)
	}
	if err := s.Store.Set(ctx, layout.Token(next), string(record), ttl); err != nil {
		return next, err
	}

	// A newer sign-in of the device keeps the account key.
	// 同设备上更新的登录保留账号键。
	accountKey := layout.Account(info.LoginID, info.Device)
	current, err := s.Store.Get(ctx, accountKey)
	switch {
	case err != nil && !errors.Is(err, adapter.ErrNotFound):
		return next, err
	case err != nil || current == old:
		if err := s.Store.Set(ctx, accountKey, next, ttl); err != nil {
			return next, err
		}
	}
	if err := s.Store.AddMember(ctx, layout.Terminal(info.LoginID), next, ttl); err != nil {
		return next, err
	}
	if err := s.markActive(ctx, next, &info); err != nil {
		return next, err
	}
	// Last, so that a failure above leaves the Token-Session where it was.
	// 放在最后：前面任一步失败时 Token-Session 原地不动。
	return next, s.moveTokenSession(ctx, old, next, ttl)
}

// untake undoes takeToken and whatever replace had written for next.
// untake 撤销 takeToken，以及 replace 为 next 写入的内容。
func (s *Service) untake(ctx context.Context, old, next string, info *TokenInfo, remaining time.Duration) error {
	record, err := json.Marshal(info)
	if err != nil {
		return errs.ErrMarshalTokenInfo(err)
	}
	failures := []error{s.Store.Set(ctx, layout.Token(old), string(record), remaining)}
	if next != "" {
		accountKey := layout.Account(info.LoginID, info.Device)
		if current, err := s.Store.Get(ctx, accountKey); err == nil && current == next {
			failures = append(failures, s.Store.Set(ctx, accountKey, old, remaining))
		}
		failures = append(failures,
			s.Store.Delete(ctx, layout.Token(next), layout.Active(next)),
			s.Store.RemoveMembers(ctx, layout.Terminal(info.LoginID), next))
	}
	return errors.Join(failures...)
}

// resume carries on a sign-in whose access token has expired.
// resume 延续访问令牌已过期的登录。
func (s *Service) resume(ctx context.Context, loginID, device, old string) (string, error) {
	if err := s.idle(ctx, old, nil); err != nil {
		return "", err
	}
	// Leftovers of the expired token must not count against the login limit, nor
	// be revoked as a displaced session, which would end its refresh token.
	// 过期令牌的残留不能占用登录名额，也不能被当作顶号对象撤销（那会连带结束它的刷新令牌）。
	accountKey := layout.Account(loginID, device)
	current, err := s.Store.Get(ctx, accountKey)
	if err != nil && !errors.Is(err, adapter.ErrNotFound) {
		return "", err
	}
	if current == old {
		if err := s.Store.Delete(ctx, accountKey); err != nil {
			return "", err
		}
	}
	if err := s.Store.RemoveMembers(ctx, layout.Terminal(loginID), old); err != nil {
		return "", err
	}

	next, err := s.Login(ctx, LoginParams{
		LoginID:    loginID,
		Device:     device,
		Fresh:      true,
		Bound:      true,
		SessionTTL: s.Config.RefreshTTL(),
		Event:      listener.EventRefresh,
	})
	if err != nil {
		return "", err
	}
	if err := s.moveTokenSession(ctx, old, next, s.Config.RefreshAccessTTL()); err != nil {
		return "", errors.Join(err, s.Revoke(ctx, next, false, listener.EventLogout))
	}
	// Expires by itself if this fails | 删除失败时会自行过期
	_ = s.Store.Delete(ctx, layout.Active(old))
	return next, nil
}

// takeToken removes the record of a live token atomically and returns it with
// the lifetime it had left, zero for none. A token that was revoked meanwhile
// keeps its marker and is reported as revoked.
// takeToken 原子地取走有效 Token 的记录，并返回它及剩余有效期（0 表示永不过期）；
// 期间被撤销的 Token 保留其标记，并按已撤销报告。
func (s *Service) takeToken(ctx context.Context, tokenValue string) (*TokenInfo, time.Duration, error) {
	key := layout.Token(tokenValue)
	remaining, err := s.Store.TTL(ctx, key)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, 0, errs.ErrTokenNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	if remaining == adapter.NoExpiry {
		remaining = 0
	}
	raw, err := s.Store.GetDel(ctx, key)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, 0, errs.ErrTokenNotFound
	}
	if err != nil {
		return nil, 0, err
	}

	var revoked error
	switch TokenState(raw) {
	case TokenStateKickout:
		revoked = errs.ErrKickedOutWithToken(tokenValue)
	case TokenStateReplaced:
		revoked = errs.ErrTokenReplacedWithToken(tokenValue)
	}
	if revoked != nil {
		return nil, 0, errors.Join(revoked, s.Store.Set(ctx, key, raw, remaining))
	}

	var info TokenInfo
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return nil, 0, errs.ErrInvalidTokenDataWrap(err)
	}
	return &info, remaining, nil
}

// idle reports ErrActiveTimeout when the sign-in of tokenValue has been unused
// for longer than ActiveTimeout. info is nil once the token has expired; an
// activity time that cannot be found then counts as idle.
// idle 在 tokenValue 所属登录闲置超过 ActiveTimeout 时返回 ErrActiveTimeout。
// Token 过期后 info 为 nil；此时找不到活跃时间按闲置处理。
func (s *Service) idle(ctx context.Context, tokenValue string, info *TokenInfo) error {
	if s.Config.ActiveTimeout <= 0 {
		return nil
	}
	var seen int64
	if info != nil {
		var err error
		if seen, err = s.LastActive(ctx, tokenValue, info); err != nil {
			return err
		}
	} else {
		str, err := s.Store.Get(ctx, layout.Active(tokenValue))
		if err != nil && !errors.Is(err, adapter.ErrNotFound) && !errors.Is(err, errs.ErrInvalidValueType) {
			return err
		}
		// A missing or unreadable value leaves seen at zero | 缺失或无法解析时 seen 保持 0
		if parsed, parseErr := strconv.ParseInt(str, 10, 64); err == nil && parseErr == nil {
			seen = parsed
		}
	}
	if time.Now().Unix()-seen > s.Config.ActiveTimeout {
		return errs.ErrActiveTimeoutWithToken(tokenValue)
	}
	return nil
}

// moveTokenSession carries the Token-Session of old over to next under its new
// id. It keeps the remaining lifetime, but never less than ttl. A missing
// session is not an error.
// moveTokenSession 把 old 的 Token-Session 以新 ID 迁到 next，保留剩余有效期且不短于 ttl；
// 不存在不算错误。
func (s *Service) moveTokenSession(ctx context.Context, old, next string, ttl time.Duration) error {
	sess, err := session.LoadWithKeyPrefix(ctx, old, s.Storage, s.Prefix, session.TokenSessionKeyPrefix)
	if errors.Is(err, errs.ErrSessionNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	remaining, err := s.Store.TTL(ctx, layout.Of(session.TokenSessionKeyPrefix, old))
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		return nil
	case err != nil:
		return err
	case remaining == adapter.NoExpiry:
		ttl = 0
	default:
		ttl = max(ttl, remaining)
	}
	sess.ID, sess.Token = next, next
	if err := sess.Persist(ctx, ttl); err != nil {
		return err
	}
	return s.DeleteTokenSession(ctx, old)
}
