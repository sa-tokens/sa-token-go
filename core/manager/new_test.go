package manager_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

type fixedPermissions struct {
	manager.DefaultStpInterface
	perms []string
}

func (f fixedPermissions) GetPermissionList(string, string) []string { return f.perms }

func TestNew(t *testing.T) {
	invalid := config.DefaultConfig()
	invalid.TokenStyle = "no-such-style"

	_, err := manager.New(nil)
	assert.ErrorIs(t, err, errs.ErrInvalidConfig, "nil storage")
	_, err = manager.New(memory.NewStorage(), manager.WithConfig(invalid))
	assert.ErrorIs(t, err, errs.ErrInvalidConfig, "invalid config")

	// The deprecated constructor fails closed instead of panicking.
	// 已弃用的构造函数按失败处理，而不是 panic。
	broken := manager.NewManager(nil, nil)
	t.Cleanup(broken.CloseManager)
	_, err = broken.Login(t.Context(), "1001")
	assert.ErrorIs(t, err, errs.ErrInvalidConfig)
	assert.False(t, broken.IsLogin(t.Context(), "any"))
}

// The data source belongs to one Manager, not to the process.
// 数据源属于单个 Manager，而不是整个进程。
func TestStpInterfacePerManager(t *testing.T) {
	a, err := manager.New(memory.NewStorage(), manager.WithStpInterface(&fixedPermissions{perms: []string{"a:read"}}))
	require.NoError(t, err)
	b, err := manager.New(memory.NewStorage())
	require.NoError(t, err)

	assert.True(t, a.HasPermission(t.Context(), "1001", "a:read"))
	assert.False(t, b.HasPermission(t.Context(), "1001", "a:read"))

	require.NoError(t, a.Close(t.Context()))
	require.NoError(t, a.Close(t.Context()), "Close must be idempotent")
}
