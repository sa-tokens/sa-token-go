package oauth2_test

import (
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newServer(t *testing.T, st adapter.Storage) *oauth2.OAuth2Server {
	t.Helper()
	srv := oauth2.NewOAuth2Server(st, "p:")
	require.NoError(t, srv.RegisterClient(&oauth2.Client{ClientID: "c", ClientSecret: "s", RedirectURIs: []string{"u"}}))
	return srv
}

func TestOAuth2Storage_Flow(t *testing.T) {
	srv := newServer(t, memory.NewStorage())

	code, err := srv.GenerateAuthorizationCode(t.Context(), "c", "u", "user", []string{"a"})
	require.NoError(t, err)
	tok, err := srv.ExchangeCodeForToken(t.Context(), code.Code, "c", "s", "u")
	require.NoError(t, err)
	got, err := srv.ValidateAccessToken(t.Context(), tok.Token)
	require.NoError(t, err)
	assert.Equal(t, tok, got)

	next, err := srv.RefreshAccessToken(t.Context(), tok.RefreshToken, "c", "s")
	require.NoError(t, err)
	_, err = srv.ValidateAccessToken(t.Context(), tok.Token)
	assert.Equal(t, oauth2.ErrInvalidAccessToken, err)

	require.NoError(t, srv.RevokeToken(t.Context(), next.Token))
	_, err = srv.RefreshAccessToken(t.Context(), next.RefreshToken, "c", "s")
	assert.EqualError(t, err, "invalid refresh token")

	// A replayed code is refused and takes its tokens with it | 重放的授权码被拒绝并带走其令牌
	_, err = srv.ExchangeCodeForToken(t.Context(), code.Code, "c", "s", "u")
	assert.Equal(t, oauth2.ErrAuthCodeUsed, err)
}

func TestOAuth2Storage_Errors(t *testing.T) {
	st := memory.NewStorage()
	srv := newServer(t, st)

	_, err := srv.ExchangeCodeForToken(t.Context(), "none", "c", "s", "u")
	assert.Equal(t, oauth2.ErrInvalidAuthCode, err)
	_, err = srv.ValidateAccessToken(t.Context(), "none")
	assert.Equal(t, oauth2.ErrInvalidAccessToken, err)
	assert.ErrorIs(t, srv.RevokeToken(t.Context(), "none"), adapter.ErrNotFound)

	require.NoError(t, st.Set(t.Context(), "p:oauth2:code:x", "{", 0))
	require.NoError(t, st.Set(t.Context(), "p:oauth2:token:x", "{", 0))
	require.NoError(t, st.Set(t.Context(), "p:oauth2:refresh:x", "{", 0))

	_, err = srv.ExchangeCodeForToken(t.Context(), "x", "c", "s", "u")
	assert.EqualError(t, err, "invalid code data")
	_, err = srv.ValidateAccessToken(t.Context(), "x")
	assert.Equal(t, oauth2.ErrInvalidTokenData, err)
	_, err = srv.RefreshAccessToken(t.Context(), "x", "c", "s")
	assert.EqualError(t, err, "invalid refresh token data")
	require.NoError(t, srv.RevokeToken(t.Context(), "x"))
	assert.False(t, storagetest.Has(st, "p:oauth2:token:x"))
}

func TestOAuth2Storage_Outage(t *testing.T) {
	down := errors.New("down")
	f := storagetest.NewFaulty(memory.NewStorage())
	srv := newServer(t, f)
	f.FailAll(down)

	_, err := srv.GenerateAuthorizationCode(t.Context(), "c", "u", "user", nil)
	assert.ErrorIs(t, err, down)
	_, err = srv.ExchangeCodeForToken(t.Context(), "x", "c", "s", "u")
	assert.Equal(t, oauth2.ErrInvalidAuthCode, err)
	_, err = srv.ValidateAccessToken(t.Context(), "x")
	assert.Equal(t, oauth2.ErrInvalidAccessToken, err)
	assert.ErrorIs(t, srv.RevokeToken(t.Context(), "x"), down)

	tpl := oauth2.NewOAuth2Template(f, "p:", nil)
	assert.False(t, tpl.IsGrantScope(t.Context(), "u", "c", []string{"a"}))
	assert.ErrorIs(t, tpl.SaveGrantScope(t.Context(), "u", "c", []string{"a"}), down)
}
