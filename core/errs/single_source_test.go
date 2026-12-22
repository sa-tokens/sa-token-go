package errs_test

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/token"
	"github.com/stretchr/testify/assert"
)

// Every package sentinel matches the one in errs and keeps its text.
// 各包的哨兵都匹配 errs 中的对应值，并且错误文本不变。
func TestSentinelsHaveOneSource(t *testing.T) {
	cases := []struct {
		local, shared error
		text          string
	}{
		{session.ErrSessionNotFound, errs.ErrSessionNotFound, "session not found: the session may have expired or been deleted"},
		{session.ErrInvalidSessionData, errs.ErrInvalidSessionData, "invalid session data: stored payload is malformed"},
		{security.ErrInvalidRefreshToken, errs.ErrRefreshTokenInvalid, "invalid refresh token"},
		{security.ErrRefreshTokenExpired, errs.ErrRefreshTokenExpired, "refresh token expired"},
		{security.ErrInvalidRefreshData, errs.ErrInvalidRefreshData, "invalid refresh token data"},
		{security.ErrInvalidNonce, errs.ErrInvalidNonce, "invalid or expired nonce"},
		{token.ErrInvalidToken, errs.ErrTokenInvalid, "invalid token"},
		{token.ErrUnexpectedSigningMethod, errs.ErrUnexpectedSigningMethod, "unexpected signing method"},
		{oauth2.ErrClientNotFound, errs.ErrOAuth2ClientNotFound, "client not found"},
		{oauth2.ErrInvalidRedirectURI, errs.ErrOAuth2InvalidRedirectURI, "invalid redirect_uri"},
		{oauth2.ErrInvalidClientCredentials, errs.ErrOAuth2InvalidClientCredentials, "invalid client credentials"},
		{oauth2.ErrInvalidAuthCode, errs.ErrOAuth2InvalidCode, "invalid authorization code"},
		{oauth2.ErrAuthCodeUsed, errs.ErrOAuth2CodeUsed, "authorization code already used"},
		{oauth2.ErrAuthCodeExpired, errs.ErrOAuth2CodeExpired, "authorization code expired"},
		{oauth2.ErrClientMismatch, errs.ErrOAuth2ClientMismatch, "client mismatch"},
		{oauth2.ErrRedirectURIMismatch, errs.ErrOAuth2RedirectMismatch, "redirect_uri mismatch"},
		{oauth2.ErrInvalidAccessToken, errs.ErrOAuth2InvalidAccessToken, "invalid access token"},
		{oauth2.ErrInvalidTokenData, errs.ErrInvalidTokenData, "invalid token data"},
	}
	for _, c := range cases {
		assert.ErrorIs(t, c.local, c.shared, c.text)
		assert.EqualError(t, c.local, c.text)
	}
}
