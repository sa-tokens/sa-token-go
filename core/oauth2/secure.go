package oauth2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// AccountCheck reports why an account may not hold tokens, a ban for instance,
// or nil.
// AccountCheck 返回账号不允许持有令牌的原因（例如封禁），允许时返回 nil。
type AccountCheck func(ctx context.Context, userID string) error

// SetAccountCheck makes issuing, refreshing and validating a user's tokens
// consult check. Set it before serving requests.
// SetAccountCheck 让用户令牌的签发、刷新和校验都经过 check。须在处理请求之前设置。
func (s *OAuth2Server) SetAccountCheck(check AccountCheck) {
	s.accountCheck = check
}

func (s *OAuth2Server) checkAccount(ctx context.Context, subjectType, userID string) error {
	if s.accountCheck == nil || subjectType == SubjectClient {
		return nil
	}
	return s.accountCheck(ctx, userID)
}

// secretMatches authenticates a client. A public client has no secret and must
// send none; a confidential one without a configured secret matches nothing.
// secretMatches 认证客户端。公开客户端没有密钥也不得发送；未配置密钥的机密客户端一律不通过。
func secretMatches(public bool, stored, given string) bool {
	if public {
		return given == ""
	}
	return stored != "" && subtle.ConstantTimeCompare([]byte(stored), []byte(given)) == 1
}

// S256Challenge derives the PKCE code_challenge of a code_verifier.
// S256Challenge 由 code_verifier 计算 PKCE 的 code_challenge。
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func verifierMatches(challenge, verifier string) bool {
	if challenge == "" {
		return true
	}
	return subtle.ConstantTimeCompare([]byte(challenge), []byte(S256Challenge(verifier))) == 1
}

// Members of the per-user index | 账号索引里的成员前缀
const (
	accessMember  = "a:"
	refreshMember = "r:"
)

// index records a user's tokens so that they can be revoked together. A driver
// without sets records nothing and relies on the account check.
// index 记录账号的令牌以便一并撤销。不支持集合的驱动不记录，依靠账号检查拦截。
func (s *OAuth2Server) index(ctx context.Context, token *AccessToken) error {
	if token.SubjectType == SubjectClient {
		return nil
	}
	key := layout.OAuth2User(token.UserID)
	if err := s.store.AddMember(ctx, key, accessMember+token.Token, DefaultRefreshTTL); err != nil {
		return err
	}
	return s.store.AddMember(ctx, key, refreshMember+token.RefreshToken, DefaultRefreshTTL)
}

// RevokeUserTokens revokes every indexed token of userID, as banning the account
// does.
// RevokeUserTokens 撤销账号在索引中的全部令牌，封禁账号时使用。
func (s *OAuth2Server) RevokeUserTokens(ctx context.Context, userID string) error {
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	key := layout.OAuth2User(userID)
	members, supported, err := s.store.Members(ctx, key)
	if err != nil || !supported || len(members) == 0 {
		return err
	}
	keys := make([]string, 0, len(members))
	for _, m := range members {
		if token, ok := strings.CutPrefix(m, accessMember); ok {
			keys = append(keys, s.getTokenKey(token))
		} else if token, ok := strings.CutPrefix(m, refreshMember); ok {
			keys = append(keys, s.getRefreshKey(token))
		}
	}
	if err := s.store.Delete(ctx, keys...); err != nil {
		return err
	}
	return s.store.RemoveMembers(ctx, key, members...)
}

// lookup finds a token by its access or its refresh value.
// lookup 按访问令牌或刷新令牌查找记录。
func (s *OAuth2Server) lookup(ctx context.Context, value string) (*AccessToken, error) {
	token, err := read[AccessToken](ctx, s.store, s.getTokenKey(value))
	if errors.Is(err, adapter.ErrNotFound) {
		token, err = read[AccessToken](ctx, s.store, s.getRefreshKey(value))
	}
	return token, err
}

// remove deletes both halves of a token pair | 删除令牌对的两部分
func (s *OAuth2Server) remove(ctx context.Context, token *AccessToken) error {
	keys := []string{s.getTokenKey(token.Token)}
	if token.RefreshToken != "" {
		keys = append(keys, s.getRefreshKey(token.RefreshToken))
	}
	return s.store.Delete(ctx, keys...)
}

// RevokeClientToken is RevokeToken for a request that names a client: the client
// must authenticate and can only revoke its own tokens.
// RevokeClientToken 是带客户端身份的撤销：客户端必须通过认证，且只能撤销自己的令牌。
func (s *OAuth2Server) RevokeClientToken(ctx context.Context, tokenString, clientID, clientSecret string) error {
	client, err := s.GetClient(clientID)
	if err != nil {
		return err
	}
	if !secretMatches(client.Public, client.ClientSecret, clientSecret) {
		return ErrInvalidClientCredentials
	}
	token, err := s.lookup(ctx, tokenString)
	switch {
	// An unknown token is already revoked, see RFC 7009 | 未知令牌视为已撤销（RFC 7009）
	case errors.Is(err, adapter.ErrNotFound):
		return nil
	case err != nil:
		return err
	case token.ClientID != clientID:
		return errs.ErrOAuth2ClientMismatch
	}
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	return s.remove(ctx, token)
}
