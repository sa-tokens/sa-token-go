package builder

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// The tests in this file are characterization tests: they pin what the Builder
// does today, including behavior marked "KNOWN DEFECT" that v0.3 will change.
// 本文件是特征测试：固定 Builder 目前的行为，其中标有 "KNOWN DEFECT" 的部分会在 v0.3 修改。

// quiet returns a builder that prints nothing, so tests keep a clean output.
// quiet 返回一个不打印任何内容的构建器，保持测试输出干净。
func quiet() *Builder {
	return NewBuilder().Storage(memory.NewStorage()).IsPrintBanner(false).IsLog(false)
}

func TestChar_Build_Defaults(t *testing.T) {
	mgr, err := quiet().Build()
	require.NoError(t, err)
	require.NotNil(t, mgr)
	t.Cleanup(mgr.CloseManager)

	cfg := mgr.GetConfig()
	assert.Equal(t, config.DefaultTokenName, cfg.TokenName)
	assert.EqualValues(t, config.DefaultTimeout, cfg.Timeout)
	assert.True(t, cfg.IsConcurrent)
	assert.True(t, cfg.IsShare)
	assert.True(t, cfg.AutoRenew)

	token, err := mgr.Login(t.Context(), "1000")
	require.NoError(t, err)
	assert.True(t, mgr.IsLogin(t.Context(), token))
}

func TestChar_Build_AppliesSetters(t *testing.T) {
	mgr, err := quiet().
		TokenName("x-token").
		Timeout(600).
		IsConcurrent(false).
		IsShare(false).
		MaxLoginCount(3).
		KeyPrefix("app1").
		Build()
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)

	cfg := mgr.GetConfig()
	assert.Equal(t, "x-token", cfg.TokenName)
	assert.EqualValues(t, 600, cfg.Timeout)
	assert.False(t, cfg.IsConcurrent)
	assert.False(t, cfg.IsShare)
	assert.Equal(t, 3, cfg.MaxLoginCount)
	// MaxRefresh follows a customized Timeout | 自定义 Timeout 后 MaxRefresh 自动跟随
	assert.EqualValues(t, 300, cfg.MaxRefresh)
}

func TestChar_Build_RejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name string
		b    *Builder
	}{
		{"no storage", NewBuilder().IsPrintBanner(false)},
		{"empty token name", quiet().TokenName("")},
		{"JWT style without a secret", quiet().TokenStyle(config.TokenStyleJWT)},
		{"renew interval below -1", quiet().RenewInterval(-2)},
		{"max refresh below -1", quiet().MaxRefresh(-2)},
		{"no token source enabled", quiet().IsReadHeader(false)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr, err := tt.b.Build()
			assert.Error(t, err)
			assert.Nil(t, mgr)
		})
	}
}

// Build applies Config.Validate, so it rejects what the Manager cannot use.
// Build 使用 Config.Validate，Manager 无法使用的取值会被拒绝。
func TestChar_Build_RejectsOutOfRangeValues(t *testing.T) {
	for name, b := range map[string]*Builder{
		"timeout":  quiet().Timeout(-2),
		"replaced": quiet().ReplacedRange("ALL"),
		"overflow": quiet().OverflowLogoutMode("DROP"),
	} {
		mgr, err := b.Build()
		assert.ErrorIs(t, err, errs.ErrInvalidConfig, name)
		assert.Nil(t, mgr, name)
	}
}

// Every Config field starts from DefaultConfig, including ones added later.
// 每个配置项都从 DefaultConfig 起步，包括后来新增的。
func TestChar_Build_KeepsConfigDefaults(t *testing.T) {
	mgr, err := quiet().Build()
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)

	def, got := config.DefaultConfig(), mgr.GetConfig()
	assert.Equal(t, def.LoginType, got.LoginType)
	assert.Equal(t, def.ReplacedRange, got.ReplacedRange)
	assert.Equal(t, def.OverflowLogoutMode, got.OverflowLogoutMode)
	assert.Equal(t, def.SafeAuthDefaultService, got.SafeAuthDefaultService)
	assert.Equal(t, def.SameTokenTimeout, got.SameTokenTimeout)
}
