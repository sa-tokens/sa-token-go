package security_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/security"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// A pair issued without the login system stores its access token.
// 脱离登录系统签发的一对令牌，访问令牌同样写入了存储。
func TestSecurity_S5_StandalonePairCanLogIn(t *testing.T) {
	st := memory.NewStorage()
	rtm := security.NewRefreshTokenManager(st, "p:", "token:", config.DefaultConfig())
	pair, err := rtm.GenerateTokenPair(t.Context(), "u", "web")
	require.NoError(t, err)
	found, err := st.Exists(t.Context(), "p:token:"+pair.AccessToken)
	require.NoError(t, err)
	assert.True(t, found)
}
