package builder

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/config"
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

func TestChar_TryBuild_Defaults(t *testing.T) {
	mgr, err := quiet().TryBuild()
	require.NoError(t, err)
	require.NotNil(t, mgr)
	t.Cleanup(mgr.CloseManager)

	cfg := mgr.GetConfig()
	assert.Equal(t, config.DefaultTokenName, cfg.TokenName)
	assert.EqualValues(t, config.DefaultTimeout, cfg.Timeout)
	assert.True(t, cfg.IsConcurrent)
	assert.True(t, cfg.IsShare)
	assert.True(t, cfg.AutoRenew)

	token, err := mgr.Login("1000")
	require.NoError(t, err)
	assert.True(t, mgr.IsLogin(token))
}

func TestChar_TryBuild_AppliesSetters(t *testing.T) {
	mgr, err := quiet().
		TokenName("x-token").
		Timeout(600).
		IsConcurrent(false).
		IsShare(false).
		MaxLoginCount(3).
		KeyPrefix("app1").
		TryBuild()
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

func TestChar_TryBuild_RejectsInvalidConfiguration(t *testing.T) {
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
			mgr, err := tt.b.TryBuild()
			assert.Error(t, err)
			assert.Nil(t, mgr)
		})
	}
}

// KNOWN DEFECT: the Builder does not validate Timeout, although Config.Validate
// rejects values below -1. A negative timeout is accepted here.
// KNOWN DEFECT：Builder 不校验 Timeout，而 Config.Validate 会拒绝小于 -1 的值；
// 经由 Builder 时负数超时会被接受。
func TestChar_TryBuild_AcceptsNegativeTimeout(t *testing.T) {
	mgr, err := quiet().Timeout(-2).TryBuild()
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)

	assert.EqualValues(t, -2, mgr.GetConfig().Timeout)
}

// KNOWN DEFECT (plan section 5): Build and MustBuild panic on an invalid
// configuration. v0.3 changes Build to return an error and removes MustBuild.
// KNOWN DEFECT（计划 §5）：配置非法时 Build 与 MustBuild 会 panic。
// v0.3 把 Build 改为返回错误，并删除 MustBuild。
func TestChar_Build_PanicsOnInvalidConfiguration(t *testing.T) {
	assert.Panics(t, func() { NewBuilder().IsPrintBanner(false).Build() })
	assert.Panics(t, func() { NewBuilder().IsPrintBanner(false).MustBuild() })
}

// KNOWN DEFECT (plan item A10): the Builder copies only part of the Config, so
// options added later cannot be set through it and silently end up as zero
// values instead of the documented defaults.
// KNOWN DEFECT（计划 A10）：Builder 只复制了 Config 的一部分字段，后来新增的配置项无法通过它设置，
// 并且悄悄变成零值，而不是文档里写的默认值。
func TestChar_TryBuild_DropsNewerConfigDefaults(t *testing.T) {
	mgr, err := quiet().TryBuild()
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)

	def := config.DefaultConfig()
	got := mgr.GetConfig()

	// What DefaultConfig promises ... | DefaultConfig 承诺的默认值……
	require.Equal(t, "login", def.LoginType)
	require.Equal(t, "CURR_DEVICE", def.ReplacedRange)
	require.Equal(t, "LOGOUT", def.OverflowLogoutMode)
	require.Equal(t, "important", def.SafeAuthDefaultService)
	require.EqualValues(t, 86400, def.SameTokenTimeout)

	// ... and what a Builder-made Manager actually gets | ……以及经由 Builder 创建的 Manager 实际拿到的值
	assert.Empty(t, got.LoginType)
	assert.Empty(t, got.ReplacedRange)
	assert.Empty(t, got.OverflowLogoutMode)
	assert.Empty(t, got.SafeAuthDefaultService)
	assert.Zero(t, got.SameTokenTimeout)
}
