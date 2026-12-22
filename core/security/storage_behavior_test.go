package security_test

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecurityStorage_Outage(t *testing.T) {
	f := storagetest.NewFaulty(memory.NewStorage())
	down := errors.New("down")

	api := security.NewApiKeyManager(f, "p:")
	temp := security.NewTempTokenManager(f, "p:")
	nonce := security.NewNonceManager(f, "p:", time.Minute)
	refresh := security.NewRefreshTokenManager(f, "p:", "token:", config.DefaultConfig())
	same := security.NewSameTokenTemplate(f, "p:", time.Minute)

	key, err := api.CreateApiKey(t.Context(), "u", "t", 60, "")
	require.NoError(t, err)
	tmp, err := temp.CreateTempToken(t.Context(), "u", 60, "")
	require.NoError(t, err)
	n, err := nonce.Generate(t.Context())
	require.NoError(t, err)
	pair, err := refresh.GenerateTokenPair(t.Context(), "u", "web")
	require.NoError(t, err)
	st, err := same.GetToken(t.Context())
	require.NoError(t, err)

	f.FailAll(down)

	_, err = api.VerifyApiKey(t.Context(), key.Key)
	assert.Equal(t, errs.ErrApiKeyNotFound, err)
	_, err = temp.VerifyTempToken(t.Context(), tmp.Token)
	assert.Equal(t, errs.ErrTempTokenNotFound, err)
	assert.False(t, nonce.Verify(t.Context(), n))
	// An outage is not an invalid token: the client must keep it.
	// 故障不等于令牌无效：客户端必须保留它。
	_, err = refresh.RefreshAccessToken(t.Context(), pair.RefreshToken)
	assert.ErrorIs(t, err, down)
	assert.NotErrorIs(t, err, security.ErrInvalidRefreshToken)
	_, err = refresh.GetRefreshTokenInfo(t.Context(), pair.RefreshToken)
	assert.ErrorIs(t, err, down)
	assert.Error(t, same.CheckToken(t.Context(), st))

	_, err = api.CreateApiKey(t.Context(), "u", "t", 60, "")
	assert.ErrorIs(t, err, down)
	_, err = temp.CreateTempToken(t.Context(), "u", 60, "")
	assert.ErrorIs(t, err, down)
	_, err = nonce.Generate(t.Context())
	assert.ErrorIs(t, err, down)
	_, err = refresh.GenerateTokenPair(t.Context(), "u", "web")
	assert.ErrorIs(t, err, down)
	assert.ErrorIs(t, api.DeleteApiKey(t.Context(), key.Key), down)
	assert.ErrorIs(t, temp.DeleteTempToken(t.Context(), tmp.Token), down)
	assert.ErrorIs(t, refresh.RevokeRefreshToken(t.Context(), pair.RefreshToken), down)
}

// A replay cannot slip through while the storage is down.
// 存储故障期间重放请求不能通过。
func TestSecurityStorage_SignReplayDuringOutage(t *testing.T) {
	f := storagetest.NewFaulty(memory.NewStorage())
	sign := security.NewSignTemplate(f, "p:", time.Minute)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := sign.Sign(map[string]string{"nonce": "n1", "timestamp": ts}, "s")

	require.NoError(t, sign.VerifySign(t.Context(), map[string]string{}, "s", ts, "n1", sig, 0))
	assert.Equal(t, errs.ErrNonceAlreadyUsed, sign.VerifySign(t.Context(), map[string]string{}, "s", ts, "n1", sig, 0))

	down := errors.New("down")
	f.FailAll(down)
	assert.ErrorIs(t, sign.VerifySign(t.Context(), map[string]string{}, "s", ts, "n1", sig, 0), down)
}

// Values are stored as JSON strings, so the in-memory driver can read a refresh
// token back just like Redis.
// 值以 JSON 字符串保存，内存驱动与 Redis 一样能读回刷新令牌。
func TestSecurityStorage_RefreshRoundTripMemory(t *testing.T) {
	st := memory.NewStorage()
	refresh := security.NewRefreshTokenManager(st, "p:", "token:", config.DefaultConfig())
	pair, err := refresh.GenerateTokenPair(t.Context(), "u", "web", "old")
	require.NoError(t, err)
	require.NoError(t, st.Set(t.Context(), "p:token:old", "info", 0))

	next, err := refresh.RefreshAccessToken(t.Context(), pair.RefreshToken)
	require.NoError(t, err)
	assert.NotEqual(t, "old", next.AccessToken)

	info, err := refresh.GetRefreshTokenInfo(t.Context(), next.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, next.AccessToken, info.AccessToken)

	// The new access token is stored and the old one is gone.
	// 新访问令牌已写入，旧的已删除。
	assert.True(t, storagetest.Has(st, "p:token:"+next.AccessToken))
	assert.False(t, storagetest.Has(st, "p:token:old"))
}
