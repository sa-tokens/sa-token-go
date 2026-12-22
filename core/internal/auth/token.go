// Package auth implements login, logout, kickout and replacement of sessions.
// Package auth 实现登录、注销、踢下线与顶号。
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
)

// TokenInfo is the record stored for a token.
// TokenInfo 是 Token 对应的存储记录。
type TokenInfo struct {
	LoginID    string `json:"loginId"`
	Device     string `json:"device"`
	CreateTime int64  `json:"createTime"`
	// ActiveTime is the sign-in time in the stored record; later activity is kept
	// under its own key, see LastActive.
	// 存储记录里的 ActiveTime 是登录时间；之后的活跃时间存在单独的键里，见 LastActive。
	ActiveTime int64 `json:"activeTime"`
	// CreateNano orders sign-ins made within one second | 区分同一秒内的先后
	CreateNano   int64  `json:"createNano,omitzero"`
	Tag          string `json:"tag,omitempty"`
	IsRememberMe bool   `json:"isRememberMe,omitzero"` // Remember-me mode | 记住我模式
	// Timeout is this token's own lifetime in seconds, when it differs from the
	// configured one.
	// Timeout 是该 Token 自己的有效期（秒），仅在与配置不同时记录。
	Timeout int64 `json:"timeout,omitzero"`
	// Bound marks the access token of a refresh-token sign-in. It is short-lived
	// and never renewed: only its refresh token prolongs the sign-in.
	// Bound 标记刷新令牌登录的访问令牌。它有效期短且不续期，登录只能靠刷新令牌延续。
	Bound bool `json:"bound,omitzero"`
}

// TokenState is the marker that replaces the record of a revoked token.
// TokenState 是被撤销 Token 的记录所替换成的状态标记。
type TokenState string

const (
	// TokenStateKickout marks a kicked-out token | 已被踢下线
	TokenStateKickout TokenState = keys.MarkerKickout
	// TokenStateReplaced marks a replaced token | 已被顶下线
	TokenStateReplaced TokenState = keys.MarkerReplaced
)

// Info returns the record of tokenValue and reports revoked tokens as errors.
// Info 返回 Token 记录；已撤销的 Token 以错误返回。
func (s *Service) Info(ctx context.Context, tokenValue string) (*TokenInfo, error) {
	return s.read(ctx, tokenValue, true)
}

// Record returns the record of tokenValue without looking at revocation markers.
// Record 返回 Token 记录，不检查撤销标记。
func (s *Service) Record(ctx context.Context, tokenValue string) (*TokenInfo, error) {
	return s.read(ctx, tokenValue, false)
}

func (s *Service) read(ctx context.Context, tokenValue string, checkState bool) (*TokenInfo, error) {
	// Callers may pass "Bearer xxx"; keys always use the bare token.
	// 调用方可能传入 "Bearer xxx"；存储键只用裸 Token。
	tokenValue = s.Strip(tokenValue)
	str, err := s.Store.Get(ctx, layout.Token(tokenValue))
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, errs.ErrInvalidTokenData
	}
	if err != nil {
		return nil, err
	}

	if checkState {
		switch TokenState(str) {
		case TokenStateKickout:
			return nil, errs.ErrKickedOutWithToken(tokenValue)
		case TokenStateReplaced:
			return nil, errs.ErrTokenReplacedWithToken(tokenValue)
		}
	}

	var info TokenInfo
	if err := json.Unmarshal([]byte(str), &info); err != nil {
		return nil, errs.ErrInvalidTokenDataWrap(err)
	}
	return &info, nil
}

// LastActive returns when the token was last used: the newer of the record and
// the activity key. Instances still running an older version write the former.
// LastActive 返回 Token 最后一次使用时间：取记录与活跃键中较新者；尚未升级的实例只写记录。
func (s *Service) LastActive(ctx context.Context, tokenValue string, info *TokenInfo) (int64, error) {
	str, err := s.Store.Get(ctx, layout.Active(s.Strip(tokenValue)))
	switch {
	case errors.Is(err, adapter.ErrNotFound), errors.Is(err, errs.ErrInvalidValueType):
		return info.ActiveTime, nil
	case err != nil:
		return 0, err
	}
	// An unreadable value falls back to the record, which can only be older.
	// 无法解析时退回记录值，它只会更早。
	seen, err := strconv.ParseInt(str, 10, 64)
	if err != nil {
		return info.ActiveTime, nil
	}
	return max(seen, info.ActiveTime), nil
}

// markActive records that the token was just used. The entry expires with the
// token, except for a Bound one: how long its sign-in has been idle must still
// be known after it expires. The token record itself is not written.
// markActive 记录 Token 刚被使用过。该条目与 Token 同时过期；Bound Token 除外：
// 它过期后仍要能判断这次登录闲置了多久。Token 记录本身不写入。
func (s *Service) markActive(ctx context.Context, tokenValue string, info *TokenInfo) error {
	ttl := s.Config.RefreshTTL()
	if !info.Bound {
		var err error
		if ttl, err = s.Store.TTL(ctx, layout.Token(tokenValue)); err != nil {
			return err
		}
		if ttl == adapter.NoExpiry {
			ttl = 0
		}
	}
	return s.Store.Set(ctx, layout.Active(tokenValue), strconv.FormatInt(time.Now().Unix(), 10), ttl)
}
