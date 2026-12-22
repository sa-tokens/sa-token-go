package manager

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Several tokens per device: the case the account key alone cannot track.
// 同一设备多个 Token：只靠账号键无法追踪的场景。
func multiTokenManager(t *testing.T, st adapter.Storage) *Manager {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.IsShare = false
	cfg.IsConcurrent = true
	cfg.AutoRenew = false
	m, err := New(st, WithConfig(cfg))
	require.NoError(t, err)
	t.Cleanup(m.CloseManager)
	return m
}

// onlyStorage hides every optional capability of a driver.
// onlyStorage 隐藏驱动的全部可选能力。
type onlyStorage struct{ adapter.Storage }

func twoLogins(t *testing.T, m *Manager) (first, second string) {
	t.Helper()
	first, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)
	second, err = m.Login(t.Context(), "1000")
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	return first, second
}

func TestTerminalIndexRevokesEveryToken(t *testing.T) {
	operations := map[string]func(m *Manager) error{
		"logout":   func(m *Manager) error { return m.Logout(t.Context(), "1000") },
		"kickout":  func(m *Manager) error { return m.Kickout(t.Context(), "1000") },
		"replaced": func(m *Manager) error { return m.Replaced(t.Context(), "1000") },
		"disable":  func(m *Manager) error { return m.Disable(t.Context(), "1000", 0) },
	}
	for name, operate := range operations {
		t.Run(name, func(t *testing.T) {
			m := multiTokenManager(t, memory.NewStorage())
			first, second := twoLogins(t, m)

			require.NoError(t, operate(m))

			assert.False(t, m.IsLogin(t.Context(), first))
			assert.False(t, m.IsLogin(t.Context(), second))
		})
	}
}

func TestTerminalIndexListsEveryToken(t *testing.T) {
	m := multiTokenManager(t, memory.NewStorage())
	first, second := twoLogins(t, m)

	tokens, err := m.GetTokenValueListByLoginID(t.Context(), "1000")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{first, second}, tokens)

	// Removing the newest token must not hide the device of the older one.
	// 删掉最新的 Token 不能让旧 Token 所在设备消失。
	require.NoError(t, m.LogoutByToken(t.Context(), second))
	devices, err := m.GetTerminalListByLoginID(t.Context(), "1000")
	require.NoError(t, err)
	assert.Equal(t, []string{DefaultDevice}, devices)
}

func TestLogoutByOlderTokenKeepsAccountMapping(t *testing.T) {
	m := multiTokenManager(t, memory.NewStorage())
	first, second := twoLogins(t, m)

	require.NoError(t, m.LogoutByToken(t.Context(), first))

	current, err := m.GetTokenValue(t.Context(), "1000")
	require.NoError(t, err)
	assert.Equal(t, second, current)
}

func TestLoginDoesNotScan(t *testing.T) {
	st := storagetest.NewFaulty(memory.NewStorage())
	m := multiTokenManager(t, st)
	m.config.MaxLoginCount = 2
	twoLogins(t, m)
	_, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)

	assert.Zero(t, st.Calls(storagetest.OpScan))
	tokens, err := m.GetTokenValueListByLoginID(t.Context(), "1000")
	require.NoError(t, err)
	assert.Len(t, tokens, 2)
}

// Tokens issued before the index existed are still revoked.
// 索引出现之前签发的 Token 仍然能被撤销。
func TestTerminalIndexCoversUnindexedTokens(t *testing.T) {
	st := memory.NewStorage()
	token, err := multiTokenManager(t, onlyStorage{st}).Login(t.Context(), "1000")
	require.NoError(t, err)

	m := multiTokenManager(t, st)
	require.NoError(t, m.Disable(t.Context(), "1000", 0))
	assert.False(t, m.IsLogin(t.Context(), token))
}

// A driver without sets keeps the v0.3 scan behavior.
// 不支持集合的驱动沿用按键扫描。
func TestTerminalIndexFallsBackToScan(t *testing.T) {
	m := multiTokenManager(t, onlyStorage{memory.NewStorage()})
	token, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)

	require.NoError(t, m.Logout(t.Context(), "1000"))
	assert.False(t, m.IsLogin(t.Context(), token))
}
