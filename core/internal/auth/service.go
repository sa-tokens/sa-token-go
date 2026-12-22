package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/internal/renew"
	"github.com/sa-tokens/sa-token-go/core/listener"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/token"
)

// DefaultDevice is the device used when the caller names none | 未指定设备时使用的设备名
const DefaultDevice = "default"

// Session keys written at login | 登录时写入的 Session 键
const (
	sessionLoginID   = "loginId"
	sessionDevice    = "device"
	sessionLoginTime = "loginTime"

	renewValue = "1"
)

var layout keys.Builder

// Service runs the session life cycle of one Manager.
// Service 负责一个 Manager 的会话生命周期。
type Service struct {
	Store     *store.Store
	Storage   adapter.Storage // For account sessions | 供账号 Session 使用
	Prefix    string
	Config    *config.Config
	Generator *token.Generator
	Events    *listener.Manager
	Renewals  *renew.Scheduler

	// Strip removes the configured token prefix | 去掉配置的 Token 前缀
	Strip              func(string) string
	CheckDisabled      func(ctx context.Context, loginID string) error
	CreateTokenSession func(ctx context.Context, tokenValue string) error
	// OnRevoke drops what hangs off a token that is being revoked.
	// OnRevoke 清理依附于被撤销 Token 的数据。
	OnRevoke           func(ctx context.Context, tokenValue string) error
	DeleteTokenSession func(ctx context.Context, tokenValue string) error
}

// LoginParams describes one login.
// LoginParams 描述一次登录。
type LoginParams struct {
	LoginID    string
	Device     string
	TTL        time.Duration
	RememberMe bool
	// Fresh asks for a token of its own even under IsShare.
	// Fresh 表示即使开启 IsShare 也签发独立的 Token。
	Fresh bool
	// Bound issues a token for a refresh-token sign-in, see TokenInfo.Bound. TTL
	// is then Config.RefreshAccessTTL.
	// Bound 表示为刷新令牌登录签发 Token，见 TokenInfo.Bound；此时 TTL 取 Config.RefreshAccessTTL。
	Bound bool
	// SessionTTL keeps the account session at least this long. The grants live
	// in it and must outlast the short access token.
	// SessionTTL 让账号 Session 至少保留这么久。权限和角色存在其中，必须比短期访问令牌活得久。
	SessionTTL time.Duration
	// Event replaces EventLogin, for a sign-in that resumes an earlier one.
	// Event 替换默认的 EventLogin，用于延续已有登录的场合。
	Event listener.Event
}

// Device returns the named device, or DefaultDevice | 返回指定设备，未指定时为默认设备
func Device(device []string) string {
	if len(device) > 0 && device[0] != "" {
		return device[0]
	}
	return DefaultDevice
}

// Expiration is the configured token lifetime, 0 for none | 配置的 Token 有效期，0 表示不过期
func (s *Service) Expiration() time.Duration {
	if s.Config.Timeout > 0 {
		return time.Duration(s.Config.Timeout) * time.Second
	}
	return 0
}

// Login signs in p and returns the token. ctx must not be cancellable, because
// the writes have to happen together.
// Login 执行登录并返回 Token。ctx 必须不可取消，因为各项写入需要一起完成。
func (s *Service) Login(ctx context.Context, p LoginParams) (string, error) {
	if err := s.CheckDisabled(ctx, p.LoginID); err != nil {
		return "", err
	}
	if err := keys.CheckLoginID(p.LoginID); err != nil {
		return "", err
	}
	if err := keys.CheckDevice(p.Device); err != nil {
		return "", err
	}
	accountKey := layout.Account(p.LoginID, p.Device)
	if p.Bound {
		p.TTL = s.Config.RefreshAccessTTL()
	}

	// Sharing a token only makes sense when several sign-ins may coexist.
	// 只有允许多处同时登录时，复用 Token 才有意义。
	if s.Config.IsShare && s.Config.IsConcurrent && !p.Fresh {
		// A remember-me login must not get an ordinary short token, or the reverse.
		// 记住我登录不能拿到普通的短期 Token，反之亦然。
		if existing, err := s.Store.Get(ctx, accountKey); err == nil && s.IsValid(ctx, existing) {
			// A Bound token belongs to someone's refresh token.
			// Bound Token 属于某个刷新令牌，不能共享。
			if info, err := s.Record(ctx, existing); err == nil && info.IsRememberMe == p.RememberMe && !info.Bound {
				return existing, nil
			}
		}
	}

	if !s.Config.IsConcurrent {
		// An old session that survives would break the single-session rule, so a
		// failure here fails the login.
		// 旧会话存活会破坏单会话约束，因此此处失败即登录失败。
		var err error
		if s.replacesAllDevices() {
			err = s.revokeAll(ctx, p.LoginID, listener.EventKickout)
		} else {
			err = s.RevokeDevice(ctx, p.LoginID, p.Device, listener.EventKickout)
		}
		if err != nil {
			return "", err
		}
	}

	tokenValue, err := s.Generator.GenerateWithTTL(p.LoginID, p.Device, p.TTL)
	if err != nil {
		return "", errs.ErrInvalidTokenDataWrap(err)
	}

	now := time.Now().Unix()
	info := &TokenInfo{
		LoginID:      p.LoginID,
		Device:       p.Device,
		CreateTime:   now,
		CreateNano:   time.Now().UnixNano(),
		ActiveTime:   now,
		IsRememberMe: p.RememberMe,
		Timeout:      ownTimeout(p),
		Bound:        p.Bound,
	}
	record, err := json.Marshal(info)
	if err != nil {
		return "", errs.ErrMarshalTokenInfo(err)
	}
	if err := s.Store.Set(ctx, layout.Token(tokenValue), string(record), p.TTL); err != nil {
		return "", err
	}
	// The account key comes first: a concurrent login can evict the token only
	// once it is listed, and then finds the key to remove with it.
	// 先写账号键：并发登录只有在 Token 入列后才能淘汰它，届时能连账号键一起删掉。
	if err := s.Store.Set(ctx, accountKey, tokenValue, p.TTL); err != nil {
		return "", err
	}
	if err := s.Store.AddMember(ctx, layout.Terminal(p.LoginID), tokenValue, p.TTL); err != nil {
		return "", err
	}

	if p.Bound {
		if err := s.markActive(ctx, tokenValue, info); err != nil {
			return "", err
		}
	}

	// The limit is applied after the new session is listed, so that concurrent
	// logins see each other and cannot exceed it together.
	// 新会话入列之后再执行数量限制，并发登录能看到彼此，无法一起越过上限。
	if s.Config.IsConcurrent && s.Config.MaxLoginCount > 0 && !s.Config.IsShare {
		if err := s.trim(ctx, p.LoginID); err != nil {
			return "", errors.Join(err, s.Revoke(ctx, tokenValue, false, listener.EventLogout))
		}
	}

	sess, ttl, err := s.accountSession(ctx, p.LoginID, sessionLifetime(p))
	if err != nil {
		return "", err
	}
	err = sess.SetMulti(ctx, map[string]any{
		sessionLoginID:   p.LoginID,
		sessionDevice:    p.Device,
		sessionLoginTime: now,
	}, ttl)
	if err != nil {
		return "", err
	}

	if s.Config.RightNowCreateTokenSession {
		if err := s.CreateTokenSession(ctx, tokenValue); err != nil {
			return "", err
		}
	}

	s.Events.Trigger(&listener.EventData{
		Event:   cmp.Or(p.Event, listener.EventLogin),
		LoginID: p.LoginID,
		Token:   tokenValue,
		Device:  p.Device,
	})
	return tokenValue, nil
}

// trim evicts the oldest sessions until the account is within MaxLoginCount.
// Concurrent logins order them alike and so pick the same victims; none of them
// spares its own token at the others' expense.
// trim 淘汰最早的会话直到账号不超过 MaxLoginCount。并发登录按同一顺序挑选、淘汰对象一致，
// 不会各自保住自己的 Token 而互相清掉。
func (s *Service) trim(ctx context.Context, loginID string) error {
	event := listener.EventLogout
	switch config.OverflowLogoutMode(strings.ToUpper(strings.TrimSpace(string(s.Config.OverflowLogoutMode)))) {
	case config.OverflowKickout:
		event = listener.EventKickout
	case config.OverflowReplaced:
		event = listener.EventReplaced
	}

	// An unreadable list must not let the limit be exceeded.
	// 列表读不出时不能放过登录数限制。
	tokens, err := s.loginTokens(ctx, loginID)
	if err != nil {
		return err
	}
	for len(tokens) > s.Config.MaxLoginCount {
		victim := s.Oldest(ctx, tokens)
		// Another login may have evicted it already, leaving nothing or a marker.
		// 可能已被并发的登录淘汰，只剩标记或什么都不剩。
		err := s.RevokeListed(ctx, loginID, "", victim, false, event)
		if err != nil && !errors.Is(err, errs.ErrInvalidTokenData) {
			return err
		}
		tokens = slices.DeleteFunc(tokens, func(t string) bool { return t == victim })
	}
	return nil
}

// replacesAllDevices reports ReplacedRange=ALL_DEVICE | 是否顶掉所有设备
func (s *Service) replacesAllDevices() bool {
	return strings.EqualFold(strings.TrimSpace(string(s.Config.ReplacedRange)), string(config.ReplacedAllDevices))
}

// revokeAll revokes every token of the account | 撤销账号的全部 Token
func (s *Service) revokeAll(ctx context.Context, loginID string, event listener.Event) error {
	list, _, err := s.all(ctx, loginID)
	if err != nil {
		return err
	}
	var failures []error
	for _, t := range list {
		device := ""
		if t.info != nil {
			device = t.info.Device
		}
		failures = append(failures, s.RevokeListed(ctx, loginID, device, t.token, false, event))
	}
	return errors.Join(failures...)
}

// sessionLifetime is how long this sign-in needs the account session; zero is
// forever.
// sessionLifetime 是本次登录需要账号 Session 保留的时长；0 表示永久。
func sessionLifetime(p LoginParams) time.Duration {
	if p.TTL <= 0 {
		return p.TTL
	}
	return max(p.TTL, p.SessionTTL)
}

// ownTimeout is the lifetime stored with a remember-me or Bound token.
// ownTimeout 是记住我或 Bound Token 记录中保存的有效期。
func ownTimeout(p LoginParams) int64 {
	if !p.RememberMe && !p.Bound {
		return 0
	}
	return int64(p.TTL / time.Second)
}

// lifetime is how long the token is renewed to: its own, else the configured one.
// lifetime 是续期时使用的有效期：优先用 Token 自己的，否则用配置值。
func (s *Service) lifetime(info *TokenInfo) time.Duration {
	switch {
	case info.Timeout > 0:
		return time.Duration(info.Timeout) * time.Second
	case info.IsRememberMe:
		// Zero leaves a token that never expires as it is | 0 表示永不过期的 Token 保持原样
		return time.Duration(max(s.Config.RememberMeTimeout, 0)) * time.Second
	}
	return s.Expiration()
}

// Oldest picks the token created first; unreadable records count as oldest.
// Oldest 返回最早创建的 Token；读不出记录的视为最早。
func (s *Service) Oldest(ctx context.Context, tokens []string) string {
	type candidate struct {
		token         string
		created, nano int64
	}
	list := make([]candidate, 0, len(tokens))
	for _, tk := range tokens {
		c := candidate{token: tk}
		if info, err := s.Record(ctx, tk); err == nil {
			c.created, c.nano = info.CreateTime, info.CreateNano
		}
		list = append(list, c)
	}
	return slices.MinFunc(list, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(a.created, b.created), cmp.Compare(a.nano, b.nano), cmp.Compare(a.token, b.token))
	}).token
}

// Refresh extends an existing token, as done by login with a given token.
// Refresh 延长已有 Token 的有效期（用指定 Token 登录时使用）。
func (s *Service) Refresh(ctx context.Context, tokenValue string) error {
	tokenValue = s.Strip(tokenValue)
	info, err := s.Info(ctx, tokenValue)
	if err != nil {
		return err
	}
	if err := s.CheckDisabled(ctx, info.LoginID); err != nil {
		return err
	}

	// Signing in by token does not revive an idle session.
	// 用 Token 登录不能让闲置超时的会话复活。
	if err := s.keepActive(ctx, tokenValue, info); err != nil {
		return err
	}
	// Only its refresh token prolongs a Bound sign-in | Bound 登录只能靠刷新令牌延续
	if expiration := s.lifetime(info); expiration > 0 && !info.Bound {
		s.extend(ctx, tokenValue, info, expiration)
	}
	// Activity is best effort, after the extension so that it gets the new TTL.
	// 活跃时间尽力记录；放在续期之后，才能拿到新的有效期。写失败只会让闲置窗口提前结束。
	_ = s.markActive(ctx, tokenValue, info)
	return nil
}

// extend resets the lifetime of the token, its account mapping and session. The
// writes are best effort, so their errors are dropped: a failed one only lets
// that key expire earlier, and the next request tries again.
// extend 重设 Token、账号映射与 Session 的有效期。写入尽力而为、错误丢弃：
// 失败只会让对应键提前过期，下一次请求会再试。
func (s *Service) extend(ctx context.Context, tokenValue string, info *TokenInfo, ttl time.Duration) {
	_ = s.Store.Expire(ctx, layout.Token(tokenValue), ttl)
	activeTTL := ttl
	if info.Bound {
		activeTTL = s.Config.RefreshTTL()
	}
	_ = s.Store.Expire(ctx, layout.Active(tokenValue), activeTTL)
	_ = s.Store.Expire(ctx, layout.Account(info.LoginID, info.Device), ttl)
	// This also indexes a token issued before the index existed.
	// 同时把索引出现之前签发的 Token 补进索引。
	_ = s.Store.AddMember(ctx, layout.Terminal(info.LoginID), tokenValue, ttl)
	// An unreadable session is left alone rather than overwritten.
	// 读不到的 Session 保持原样，不能用空会话覆盖。
	if sess, err := s.loadSession(ctx, info.LoginID); err == nil {
		if keep, err := s.SessionTTL(ctx, info.LoginID, ttl); err == nil {
			_ = sess.Renew(ctx, keep)
		}
	}
	// The Token-Session lives as long as its token | Token-Session 与 Token 同寿
	if ttl > 0 {
		_ = s.Store.Expire(ctx, layout.Of(session.TokenSessionKeyPrefix, tokenValue), ttl)
	}
}

// loadSession returns the stored account session, or a new one when there is none
// or the stored data cannot be decoded.
// loadSession 返回已存的账号 Session；不存在或内容无法解码时返回新会话。
func (s *Service) loadSession(ctx context.Context, loginID string) (*session.Session, error) {
	sess, err := session.Load(ctx, loginID, s.Storage, s.Prefix)
	if errors.Is(err, errs.ErrSessionNotFound) || errors.Is(err, errs.ErrInvalidSessionData) {
		return session.NewSession(loginID, s.Storage, s.Prefix), nil
	}
	return sess, err
}

// accountSession loads the account session together with the lifetime to store
// it with: signing in never shortens what is already there.
// accountSession 读取账号 Session 并给出写回时使用的有效期：登录不会缩短已有的有效期。
func (s *Service) accountSession(ctx context.Context, loginID string, ttl time.Duration) (*session.Session, time.Duration, error) {
	sess, err := s.loadSession(ctx, loginID)
	if err != nil {
		return nil, 0, err
	}
	keep, err := s.SessionTTL(ctx, loginID, ttl)
	if err != nil {
		return nil, 0, err
	}
	return sess, keep, nil
}

// SessionTTL returns the lifetime to store the account session with: the longer
// of ttl and what it has left, so that nothing shortens it. Zero means no expiry.
// SessionTTL 返回账号 Session 写回时应使用的有效期：ttl 与剩余时间取较长者，保证不被缩短。
// 0 表示永不过期。
func (s *Service) SessionTTL(ctx context.Context, loginID string, ttl time.Duration) (time.Duration, error) {
	remaining, err := s.Store.TTL(ctx, layout.Of(session.AccountSessionKeyPrefix, loginID))
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		return ttl, nil
	case err != nil:
		return 0, err
	case remaining == adapter.NoExpiry:
		return 0, nil
	case ttl > 0:
		return max(ttl, remaining), nil
	}
	return ttl, nil
}

// Extend renews token, account mapping and session to ttl.
// Extend 将 Token、账号映射与 Session 续到 ttl。
func (s *Service) Extend(ctx context.Context, tokenValue string, ttl time.Duration) error {
	tokenValue = s.Strip(tokenValue)
	info, err := s.Record(ctx, tokenValue)
	if err != nil {
		return err
	}
	s.extend(ctx, tokenValue, info, ttl)
	return nil
}

// Touch sets the last-active time of the token to now | 将 Token 的最后活跃时间设为现在
func (s *Service) Touch(ctx context.Context, tokenValue string) error {
	tokenValue = s.Strip(tokenValue)
	info, err := s.Record(ctx, tokenValue)
	if err != nil {
		return err
	}
	return s.markActive(ctx, tokenValue, info)
}

// IsValid reports whether the token is signed in and schedules its renewal.
// IsValid 判断 Token 是否有效，并按需安排续期。
func (s *Service) IsValid(ctx context.Context, tokenValue string) bool {
	ok, _ := s.Validate(ctx, tokenValue)
	return ok
}

// Validate is IsValid keeping the reason. A revoked or unreadable token is an
// error; an empty one is neither valid nor an error.
// Validate 与 IsValid 相同但保留原因。已撤销或读不到的 Token 返回错误；空 Token 既无效也不算错误。
func (s *Service) Validate(ctx context.Context, tokenValue string) (bool, error) {
	if tokenValue == "" {
		return false, nil
	}
	tokenValue = s.Strip(tokenValue)
	// Info says why a revoked token is invalid | Info 返回的错误说明 Token 为何失效
	info, err := s.Info(ctx, tokenValue)
	if err != nil {
		return false, err
	}
	// A ban holds even if revoking the token failed | 即使撤销令牌失败，封禁也生效
	if err := s.CheckDisabled(ctx, info.LoginID); err != nil {
		return false, err
	}
	if err := s.keepActive(ctx, tokenValue, info); err != nil {
		return false, err
	}
	if !info.Bound {
		s.Renewals.Schedule(ctx, layout.Token(tokenValue), layout.Renew(tokenValue), func(ctx context.Context) {
			s.renew(ctx, tokenValue)
		})
	}
	return true, nil
}

// keepActive refuses a session idle for longer than ActiveTimeout and records
// that this one was just used.
// keepActive 拒绝闲置超过 ActiveTimeout 的会话，并记录本次使用。
func (s *Service) keepActive(ctx context.Context, tokenValue string, info *TokenInfo) error {
	if s.Config.ActiveTimeout <= 0 {
		return nil
	}
	// An unreadable activity time refuses the request | 读不到活跃时间时拒绝请求
	seen, err := s.LastActive(ctx, tokenValue, info)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if now-seen > s.Config.ActiveTimeout {
		return errs.ErrActiveTimeoutWithToken(tokenValue)
	}
	// At most one write a second; a failed one only shortens the idle window.
	// 每秒最多写一次；写失败只会让闲置窗口提前结束。
	if now > seen {
		_ = s.markActive(ctx, tokenValue, info)
	}
	return nil
}

// renew runs in the background after a request used the token.
// renew 在请求使用 Token 之后于后台执行。
func (s *Service) renew(ctx context.Context, tokenValue string) {
	info, err := s.Info(ctx, tokenValue)
	if err != nil || info.LoginID == "" || info.Device == "" {
		return
	}
	if expiration := s.lifetime(info); expiration > 0 {
		s.extend(ctx, tokenValue, info, expiration)
	}
	// Background and best effort: a lost write only shortens the idle window or
	// lets the next request renew again.
	// 后台尽力而为：写失败只会缩短闲置窗口，或让下一次请求再续期一次。
	_ = s.markActive(ctx, tokenValue, info)
	if s.Config.RenewInterval > 0 {
		_ = s.Store.Set(ctx, layout.Renew(tokenValue), renewValue, time.Duration(s.Config.RenewInterval)*time.Second)
	}
}
