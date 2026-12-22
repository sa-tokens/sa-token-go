package manager

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const jwtTestSecret = "0123456789abcdef0123456789abcdef"

func jwtManager(t *testing.T, mutate func(*config.Config)) *Manager {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.TokenStyle = config.TokenStyleJWT
	cfg.JwtSecretKey = jwtTestSecret
	cfg.Timeout = 30 * 24 * 3600
	cfg.RememberMeTimeout = 90 * 24 * 3600
	cfg.RefreshAccessTimeout = 3600
	cfg.RefreshTokenTimeout = 7 * 24 * 3600
	cfg.IsPrintBanner = false
	if mutate != nil {
		mutate(cfg)
	}
	mgr, err := New(memory.NewStorage(), WithConfig(cfg))
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)
	return mgr
}

// lifetime is exp-iat, or 0 without exp | exp-iat；没有 exp 时为 0
func lifetime(t *testing.T, tokenValue string) int64 {
	t.Helper()
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(tokenValue, claims, func(*jwt.Token) (any, error) { return []byte(jwtTestSecret), nil })
	require.NoError(t, err)
	if claims["exp"] == nil {
		return 0
	}
	return int64(claims["exp"].(float64) - claims["iat"].(float64))
}

// TestJWTExpFollowsTokenLifetime checks that a service verifying only the
// signature stops accepting a token when the token expires here.
// TestJWTExpFollowsTokenLifetime 保证只验签名的服务在 Token 于本库过期时也停止接受它。
func TestJWTExpFollowsTokenLifetime(t *testing.T) {
	ctx := t.Context()
	mgr := jwtManager(t, nil)

	plain, err := mgr.Login(ctx, "1", "web")
	require.NoError(t, err)
	assert.Equal(t, int64(30*24*3600), lifetime(t, plain), "login")

	remember, err := mgr.LoginRememberMe(ctx, "1", "app")
	require.NoError(t, err)
	assert.Equal(t, int64(90*24*3600), lifetime(t, remember), "remember me")

	pair, err := mgr.LoginWithRefreshToken(ctx, "1", "h5")
	require.NoError(t, err)
	assert.Equal(t, int64(3600), lifetime(t, pair.AccessToken), "refresh sign-in")

	rotated, err := mgr.RefreshAccessToken(ctx, pair.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, int64(3600), lifetime(t, rotated.AccessToken), "rotation")

	never := jwtManager(t, func(c *config.Config) { c.Timeout = config.NoLimit })
	forever, err := never.Login(ctx, "1")
	require.NoError(t, err)
	assert.Equal(t, int64(0), lifetime(t, forever), "never expires")
}

// TestJWTTokensAreUnique checks that tokens issued within one second differ. An
// equal string would revive a signed-out token and break rotation.
// TestJWTTokensAreUnique 保证同一秒内签发的 Token 互不相同；相同的字符串会让已登出的
// Token 复活，并破坏轮换。
func TestJWTTokensAreUnique(t *testing.T) {
	ctx := t.Context()
	mgr := jwtManager(t, func(c *config.Config) { c.IsShare = false })
	// All within one second | 保证处于同一秒内
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))

	first, err := mgr.Login(ctx, "1", "web")
	require.NoError(t, err)
	require.NoError(t, mgr.LogoutByToken(ctx, first))
	second, err := mgr.Login(ctx, "1", "web")
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
	assert.False(t, mgr.IsLogin(ctx, first), "a signed-out token must stay signed out")

	pair, err := mgr.LoginWithRefreshToken(ctx, "2", "web")
	require.NoError(t, err)
	rotated, err := mgr.RefreshAccessToken(ctx, pair.RefreshToken)
	require.NoError(t, err)
	assert.NotEqual(t, pair.AccessToken, rotated.AccessToken)
	require.NoError(t, mgr.Logout(ctx, "2", "web"))
	assert.False(t, mgr.IsLogin(ctx, rotated.AccessToken), "logout must reach the rotated token")
}
