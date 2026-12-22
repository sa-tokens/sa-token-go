package manager

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// The tests in this file are characterization tests: they pin what the Manager
// does today so that the v0.3 restructuring can be checked against it. A test
// marked "KNOWN DEFECT" pins behavior that is wrong and is scheduled to change;
// when that fix lands, the test must be updated in the same change.
//
// 本文件是特征测试：把 Manager 目前的行为固定下来，作为 v0.3 重构的对照基准。
// 标有 "KNOWN DEFECT" 的用例固定的是错误行为，后续会修复；修复时必须在同一次改动里更新该用例。

// newCharManager builds a Manager on a fresh in-memory storage. mutate may
// adjust the default configuration.
// newCharManager 基于全新的内存存储创建 Manager，mutate 可以调整默认配置。
func newCharManager(t *testing.T, mutate func(cfg *config.Config)) (*Manager, adapter.Storage) {
	t.Helper()

	cfg := config.DefaultConfig()
	cfg.IsPrintBanner = false
	if mutate != nil {
		mutate(cfg)
	}
	st := memory.NewStorage()
	m := NewManager(st, cfg)
	t.Cleanup(m.CloseManager)
	return m, st
}

// storedString reads key and requires the stored value to be a string.
// storedString 读取 key，并要求存储的值是字符串。
func storedString(t *testing.T, st adapter.Storage, key string) string {
	t.Helper()
	s, err := st.Get(t.Context(), key)
	require.NoError(t, err, "Get(%q)", key)
	return s
}

// sortedKeys returns every key in the storage, sorted.
// sortedKeys 返回存储中的全部键（已排序）。
func sortedKeys(t *testing.T, st adapter.Storage) []string {
	t.Helper()
	var keys []string
	for key, err := range st.Scan(t.Context(), "*") {
		require.NoError(t, err)
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// TestChar_StorageLayoutAfterLogin pins the keys and the value encoding written
// by a login. Data written by v0.2.x must stay readable, so this layout may only
// change together with a migration note.
// TestChar_StorageLayoutAfterLogin 固定一次登录写入的键与值的编码。
// v0.2.x 写入的数据必须保持可读，因此这个布局只能随迁移说明一起变更。
func TestChar_StorageLayoutAfterLogin(t *testing.T) {
	m, st := newCharManager(t, nil)

	token, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)
	require.NotEmpty(t, token)

	assert.Equal(t, []string{
		"satoken:account:1000:default",
		"satoken:session:1000",
		"satoken:terminal:1000",
		"satoken:token:" + token,
	}, sortedKeys(t, st))

	// account key -> the token itself | 账号键的值就是 Token 本身
	assert.Equal(t, token, storedString(t, st, "satoken:account:1000:default"))

	// token key -> JSON TokenInfo | Token 键的值是 JSON 编码的 TokenInfo
	var info map[string]any
	require.NoError(t, json.Unmarshal([]byte(storedString(t, st, "satoken:token:"+token)), &info))
	assert.Equal(t, "1000", info["loginId"])
	assert.Equal(t, "default", info["device"])
	assert.Contains(t, info, "createTime")
	assert.Contains(t, info, "activeTime")

	// session key -> JSON session | Session 键的值是 JSON 编码的会话
	var sess map[string]any
	require.NoError(t, json.Unmarshal([]byte(storedString(t, st, "satoken:session:1000")), &sess))
	assert.Equal(t, "1000", sess["id"])
	assert.Equal(t, "Account-Session", sess["type"])
	assert.Equal(t, "1000", sess["loginId"])
	data, ok := sess["data"].(map[string]any)
	require.True(t, ok, "session data = %T, want object", sess["data"])
	assert.Equal(t, "1000", data["loginId"])
	assert.Equal(t, "default", data["device"])
	assert.Contains(t, data, "loginTime")

	// All three keys carry the configured timeout | 三个键的 TTL 都等于配置的超时时间
	want := time.Duration(config.DefaultTimeout) * time.Second
	for _, key := range sortedKeys(t, st) {
		ttl, err := st.TTL(t.Context(), key)
		require.NoError(t, err)
		assert.InDelta(t, want.Seconds(), ttl.Seconds(), 2, "TTL(%q)", key)
	}
}

// TestChar_ReadsDataWrittenByV024 feeds the Manager values in the exact form
// v0.2.4 stores them and checks that they are understood.
// TestChar_ReadsDataWrittenByV024 把 v0.2.4 实际存储的值原样写入，验证 Manager 能正确识别。
func TestChar_ReadsDataWrittenByV024(t *testing.T) {
	m, st := newCharManager(t, nil)

	require.NoError(t, st.Set(t.Context(), "satoken:token:tok-live",
		`{"loginId":"1000","device":"default","createTime":1797667139,"activeTime":1797667139}`, time.Hour))
	require.NoError(t, st.Set(t.Context(), "satoken:account:1000:default", "tok-live", time.Hour))
	require.NoError(t, st.Set(t.Context(), "satoken:session:1000",
		`{"id":"1000","type":"Account-Session","loginId":"1000","createTime":1797667139,"data":{"device":"default","loginId":"1000","loginTime":1797667139,"permissions":["user:read","order:*"],"roles":["admin"]}}`,
		time.Hour))
	require.NoError(t, st.Set(t.Context(), "satoken:token:tok-kicked", "KICK_OUT", time.Hour))
	require.NoError(t, st.Set(t.Context(), "satoken:token:tok-replaced", "BE_REPLACED", time.Hour))
	require.NoError(t, st.Set(t.Context(), "satoken:disable:2000", "1", time.Hour))

	assert.True(t, m.IsLogin(t.Context(), "tok-live"))
	loginID, err := m.GetLoginID(t.Context(), "tok-live")
	require.NoError(t, err)
	assert.Equal(t, "1000", loginID)

	got, err := m.GetTokenValue(t.Context(), "1000")
	require.NoError(t, err)
	assert.Equal(t, "tok-live", got)

	assert.True(t, m.HasPermission(t.Context(), "1000", "user:read"))
	assert.True(t, m.HasPermission(t.Context(), "1000", "order:delete"), "order:* must cover order:delete")
	assert.False(t, m.HasPermission(t.Context(), "1000", "user:write"))
	assert.True(t, m.HasRole(t.Context(), "1000", "admin"))

	_, err = m.CheckLoginWithState(t.Context(), "tok-kicked")
	assert.ErrorIs(t, err, errs.ErrKickedOut)
	_, err = m.CheckLoginWithState(t.Context(), "tok-replaced")
	assert.ErrorIs(t, err, errs.ErrTokenReplaced)

	assert.True(t, m.IsDisable(t.Context(), "2000"))
}

func TestChar_LoginAndLookup(t *testing.T) {
	m, _ := newCharManager(t, nil)

	token, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)

	assert.True(t, m.IsLogin(t.Context(), token))
	assert.NoError(t, m.CheckLogin(t.Context(), token))

	loginID, err := m.GetLoginID(t.Context(), token)
	require.NoError(t, err)
	assert.Equal(t, "1000", loginID)

	info, err := m.GetTokenInfo(t.Context(), token)
	require.NoError(t, err)
	assert.Equal(t, "1000", info.LoginID)
	assert.Equal(t, DefaultDevice, info.Device)

	// An empty device argument means the default device | 设备参数为空串等同于默认设备
	got, err := m.GetTokenValue(t.Context(), "1000", "")
	require.NoError(t, err)
	assert.Equal(t, token, got)
}

func TestChar_UnknownAndEmptyToken(t *testing.T) {
	m, _ := newCharManager(t, nil)

	for _, token := range []string{"", "no-such-token"} {
		assert.False(t, m.IsLogin(t.Context(), token), "IsLogin(%q)", token)
		assert.ErrorIs(t, m.CheckLogin(t.Context(), token), errs.ErrNotLogin, "CheckLogin(%q)", token)
		_, err := m.GetLoginID(t.Context(), token)
		assert.ErrorIs(t, err, errs.ErrNotLogin, "GetLoginID(%q)", token)
	}

	// CheckLoginWithState reports an empty token without an error.
	// CheckLoginWithState 对空 Token 返回 false 且不带错误。
	ok, err := m.CheckLoginWithState(t.Context(), "")
	assert.False(t, ok)
	assert.NoError(t, err)
}

func TestChar_ShareAndConcurrency(t *testing.T) {
	t.Run("IsShare returns the existing token", func(t *testing.T) {
		m, _ := newCharManager(t, nil) // defaults: IsConcurrent=true, IsShare=true

		first, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)
		second, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		assert.Equal(t, first, second)
	})

	t.Run("different devices get different tokens", func(t *testing.T) {
		m, _ := newCharManager(t, nil)

		web, err := m.Login(t.Context(), "1000", "web")
		require.NoError(t, err)
		app, err := m.Login(t.Context(), "1000", "app")
		require.NoError(t, err)

		assert.NotEqual(t, web, app)
		assert.True(t, m.IsLogin(t.Context(), web))
		assert.True(t, m.IsLogin(t.Context(), app))

		list, err := m.GetTokenValueListByLoginID(t.Context(), "1000")
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{web, app}, list)
	})

	// The earlier token is marked KICK_OUT, not BE_REPLACED: the code calls the
	// kickout path here. Java sa-token reports this case as "replaced", so a
	// client cannot tell "an admin kicked me" from "I logged in elsewhere".
	// Recorded as plan item Q24; this test pins today's behavior.
	// 之前的 Token 被标记为 KICK_OUT 而不是 BE_REPLACED：这里代码走的是踢人下线的路径。
	// Java 版 sa-token 把这种情况报告为「被顶下线」，因此客户端目前无法区分
	// 「被管理员踢下线」与「自己在别处登录」。已记为计划 Q24，本用例固定的是现状。
	t.Run("IsConcurrent=false ends the earlier login on the same device", func(t *testing.T) {
		m, _ := newCharManager(t, func(cfg *config.Config) {
			cfg.IsConcurrent = false
			cfg.IsShare = false
		})

		first, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)
		second, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		assert.NotEqual(t, first, second)
		assert.True(t, m.IsLogin(t.Context(), second))
		assert.False(t, m.IsLogin(t.Context(), first))
		_, err = m.CheckLoginWithState(t.Context(), first)
		assert.ErrorIs(t, err, errs.ErrKickedOut)
	})
}

func TestChar_Logout(t *testing.T) {
	t.Run("by login id", func(t *testing.T) {
		m, st := newCharManager(t, nil)
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		require.NoError(t, m.Logout(t.Context(), "1000"))

		assert.False(t, m.IsLogin(t.Context(), token))
		assert.ErrorIs(t, m.CheckLogin(t.Context(), token), errs.ErrNotLogin)
		// The token and account keys are removed; the account session is kept.
		// Token 键与账号键被删除，账号会话保留。
		assert.Equal(t, []string{"satoken:session:1000"}, sortedKeys(t, st))
	})

	t.Run("by token", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		require.NoError(t, m.LogoutByToken(t.Context(), token))

		assert.False(t, m.IsLogin(t.Context(), token))
	})

	t.Run("logging out twice is not an error", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		_, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		require.NoError(t, m.Logout(t.Context(), "1000"))
		assert.NoError(t, m.Logout(t.Context(), "1000"))
		assert.NoError(t, m.Logout(t.Context(), "never-logged-in"))
		assert.NoError(t, m.LogoutByToken(t.Context(), ""))
	})

	t.Run("only the named device is logged out", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		web, err := m.Login(t.Context(), "1000", "web")
		require.NoError(t, err)
		app, err := m.Login(t.Context(), "1000", "app")
		require.NoError(t, err)

		require.NoError(t, m.Logout(t.Context(), "1000", "web"))

		assert.False(t, m.IsLogin(t.Context(), web))
		assert.True(t, m.IsLogin(t.Context(), app))
	})
}

func TestChar_KickoutAndReplaced(t *testing.T) {
	tests := []struct {
		name    string
		act     func(m *Manager) error
		marker  string
		wantErr error
	}{
		{"Kickout", func(m *Manager) error { return m.Kickout(t.Context(), "1000") }, "KICK_OUT", errs.ErrKickedOut},
		{"Replaced", func(m *Manager) error { return m.Replaced(t.Context(), "1000") }, "BE_REPLACED", errs.ErrTokenReplaced},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, st := newCharManager(t, nil)
			token, err := m.Login(t.Context(), "1000")
			require.NoError(t, err)

			require.NoError(t, tt.act(m))

			// The token key stays, holding a marker instead of the TokenInfo.
			// Token 键仍然存在，但值从 TokenInfo 变成了状态标记。
			assert.Equal(t, tt.marker, storedString(t, st, "satoken:token:"+token))
			assert.False(t, storagetest.Has(st, "satoken:account:1000:default"))

			assert.False(t, m.IsLogin(t.Context(), token))
			_, err = m.CheckLoginWithState(t.Context(), token)
			assert.ErrorIs(t, err, tt.wantErr)

			// CheckLogin hides the reason and only reports "not logged in".
			// CheckLogin 不暴露原因，只报告「未登录」。
			err = m.CheckLogin(t.Context(), token)
			assert.ErrorIs(t, err, errs.ErrNotLogin)
			assert.NotErrorIs(t, err, tt.wantErr)

			// A new login works and yields a fresh token | 可以重新登录，并得到新的 Token
			again, err := m.Login(t.Context(), "1000")
			require.NoError(t, err)
			assert.NotEqual(t, token, again)
			assert.True(t, m.IsLogin(t.Context(), again))
		})
	}

	t.Run("by token", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		require.NoError(t, m.KickoutByToken(t.Context(), token))

		_, err = m.CheckLoginWithState(t.Context(), token)
		assert.ErrorIs(t, err, errs.ErrKickedOut)
	})

	t.Run("kicking a user who is not logged in is not an error", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		assert.NoError(t, m.Kickout(t.Context(), "nobody"))
		assert.NoError(t, m.Replaced(t.Context(), "nobody"))
	})
}

func TestChar_Disable(t *testing.T) {
	t.Run("timed", func(t *testing.T) {
		m, st := newCharManager(t, nil)
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		require.NoError(t, m.Disable(t.Context(), "1000", time.Hour))

		assert.True(t, m.IsDisable(t.Context(), "1000"))
		assert.Equal(t, "1", storedString(t, st, "satoken:disable:1000"))
		secs, err := m.GetDisableTime(t.Context(), "1000")
		require.NoError(t, err)
		assert.InDelta(t, 3600, secs, 2)

		// Disabling ends the existing login and blocks a new one.
		// 封禁会终止已有登录，并阻止再次登录。
		assert.False(t, m.IsLogin(t.Context(), token))
		_, err = m.Login(t.Context(), "1000")
		assert.ErrorIs(t, err, errs.ErrAccountDisabled)

		require.NoError(t, m.Untie(t.Context(), "1000"))
		assert.False(t, m.IsDisable(t.Context(), "1000"))
		_, err = m.Login(t.Context(), "1000")
		assert.NoError(t, err)
	})

	t.Run("permanent", func(t *testing.T) {
		m, _ := newCharManager(t, nil)

		require.NoError(t, m.Disable(t.Context(), "1000", 0))

		assert.True(t, m.IsDisable(t.Context(), "1000"))
		secs, err := m.GetDisableTime(t.Context(), "1000")
		require.NoError(t, err)
		assert.EqualValues(t, -1, secs)
	})

	t.Run("not disabled", func(t *testing.T) {
		m, _ := newCharManager(t, nil)

		assert.False(t, m.IsDisable(t.Context(), "1000"))
		// Every driver answers (-2, error) for a key that does not exist.
		// 键不存在时，任何驱动都返回 (-2, error)。
		secs, err := m.GetDisableTime(t.Context(), "1000")
		assert.Error(t, err)
		assert.EqualValues(t, -2, secs)
	})
}

func TestChar_PermissionsAndRoles(t *testing.T) {
	m, _ := newCharManager(t, nil)
	_, err := m.Login(t.Context(), "1000")
	require.NoError(t, err)

	require.NoError(t, m.SetPermissions(t.Context(), "1000", []string{"user:read", "order:*"}))
	require.NoError(t, m.SetRoles(t.Context(), "1000", []string{"admin", "auditor"}))

	perms, err := m.GetPermissions(t.Context(), "1000")
	require.NoError(t, err)
	assert.Equal(t, []string{"user:read", "order:*"}, perms)

	permTests := []struct {
		perm string
		want bool
	}{
		{"user:read", true},
		{"user:write", false},
		{"order:delete", true},
		{"order", false},
		{"", false},
	}
	for _, tt := range permTests {
		assert.Equal(t, tt.want, m.HasPermission(t.Context(), "1000", tt.perm), "HasPermission(%q)", tt.perm)
	}

	assert.True(t, m.HasPermissionsAnd(t.Context(), "1000", []string{"user:read", "order:list"}))
	assert.False(t, m.HasPermissionsAnd(t.Context(), "1000", []string{"user:read", "user:write"}))
	assert.True(t, m.HasPermissionsOr(t.Context(), "1000", []string{"user:write", "user:read"}))
	assert.False(t, m.HasPermissionsOr(t.Context(), "1000", []string{"user:write", "user:delete"}))

	assert.True(t, m.HasRole(t.Context(), "1000", "admin"))
	assert.False(t, m.HasRole(t.Context(), "1000", "root"))
	assert.True(t, m.HasRolesAnd(t.Context(), "1000", []string{"admin", "auditor"}))
	assert.False(t, m.HasRolesAnd(t.Context(), "1000", []string{"admin", "root"}))
	assert.True(t, m.HasRolesOr(t.Context(), "1000", []string{"root", "auditor"}))

	// Another account sees none of it | 其他账号看不到这些权限与角色
	assert.False(t, m.HasPermission(t.Context(), "2000", "user:read"))
	assert.False(t, m.HasRole(t.Context(), "2000", "admin"))
}

func TestChar_SessionAcrossLogins(t *testing.T) {
	t.Run("a shared-token login keeps the session", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		_, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)
		require.NoError(t, m.SetPermissions(t.Context(), "1000", []string{"user:read"}))

		_, err = m.Login(t.Context(), "1000") // returns the existing token | 返回已有 Token
		require.NoError(t, err)

		assert.True(t, m.HasPermission(t.Context(), "1000", "user:read"))
	})

	// A new login keeps the permissions, roles and data of the account session (Q16).
	// 新的登录保留账号会话里的权限、角色与数据（Q16）。
	t.Run("a login on another device keeps the session", func(t *testing.T) {
		m, _ := newCharManager(t, nil)
		_, err := m.Login(t.Context(), "1000", "web")
		require.NoError(t, err)
		require.NoError(t, m.SetPermissions(t.Context(), "1000", []string{"user:read"}))

		_, err = m.Login(t.Context(), "1000", "app")
		require.NoError(t, err)

		assert.True(t, m.HasPermission(t.Context(), "1000", "user:read"))
	})
}

func TestChar_KeyPrefix(t *testing.T) {
	t.Run("custom prefix", func(t *testing.T) {
		m, st := newCharManager(t, func(cfg *config.Config) { cfg.KeyPrefix = "app1:" })
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		assert.Equal(t, []string{
			"app1:account:1000:default",
			"app1:session:1000",
			"app1:terminal:1000",
			"app1:token:" + token,
		}, sortedKeys(t, st))
	})

	// An empty prefix selects the default one; set "satoken" to read v0.2.4 data
	// written with an empty prefix.
	// 前缀为空时使用默认前缀；要读取 v0.2.4 在空前缀下写入的数据，请显式设为 "satoken"。
	t.Run("empty prefix", func(t *testing.T) {
		m, st := newCharManager(t, func(cfg *config.Config) { cfg.KeyPrefix = "" })
		token, err := m.Login(t.Context(), "1")
		require.NoError(t, err)

		assert.Equal(t, []string{
			"satoken:account:1:default",
			"satoken:session:1",
			"satoken:terminal:1",
			"satoken:token:" + token,
		}, sortedKeys(t, st))
	})
}

// TestChar_StorageOutage pins how the Manager reacts when the storage fails.
// TestChar_StorageOutage 固定存储故障时 Manager 的反应。
func TestChar_StorageOutage(t *testing.T) {
	errDown := errors.New("storage down")

	newFaultyManager := func(t *testing.T) (*Manager, *storagetest.Faulty) {
		t.Helper()
		cfg := config.DefaultConfig()
		cfg.IsPrintBanner = false
		// Keep the asynchronous renewal out of the picture | 排除异步续期的干扰
		cfg.AutoRenew = false
		f := storagetest.NewFaulty(memory.NewStorage())
		m := NewManager(f, cfg)
		t.Cleanup(m.CloseManager)
		return m, f
	}

	t.Run("login checks fail closed", func(t *testing.T) {
		m, f := newFaultyManager(t)
		token, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)

		f.FailAll(errDown)

		assert.False(t, m.IsLogin(t.Context(), token))
		assert.Error(t, m.CheckLogin(t.Context(), token))
		_, err = m.GetLoginID(t.Context(), token)
		assert.Error(t, err)

		f.Heal()
		assert.True(t, m.IsLogin(t.Context(), token), "the login must be intact once the storage is back")
	})

	t.Run("login fails when the storage cannot be written", func(t *testing.T) {
		m, f := newFaultyManager(t)
		f.Fail(storagetest.OpSet, errDown)

		_, err := m.Login(t.Context(), "1000")

		assert.Error(t, err)
	})

	t.Run("permission checks fail closed", func(t *testing.T) {
		m, f := newFaultyManager(t)
		_, err := m.Login(t.Context(), "1000")
		require.NoError(t, err)
		require.NoError(t, m.SetPermissions(t.Context(), "1000", []string{"user:read"}))
		require.NoError(t, m.SetRoles(t.Context(), "1000", []string{"admin"}))

		f.FailAll(errDown)

		assert.False(t, m.HasPermission(t.Context(), "1000", "user:read"))
		assert.False(t, m.HasRole(t.Context(), "1000", "admin"))
	})

	// A ban that cannot be read counts as a ban (S7).
	// 读不到的封禁记录按已封禁处理（S7）。
	t.Run("disable check fails closed", func(t *testing.T) {
		m, f := newFaultyManager(t)
		require.NoError(t, m.Disable(t.Context(), "1000", time.Hour))
		require.True(t, m.IsDisable(t.Context(), "1000"))

		f.Fail(storagetest.OpExists, errDown)
		f.Fail(storagetest.OpGet, errDown)

		assert.True(t, m.IsDisable(t.Context(), "1000"))
	})
}

// TestChar_GetNilNilIsNotLoggedIn pins that a driver reporting a missing key as
// (nil, nil) does not make every token look valid.
// TestChar_GetNilNilIsNotLoggedIn 固定：用 (nil, nil) 表示键不存在的驱动，
// 不会让任意 Token 都被判定为已登录。
func TestChar_GetNilNilIsNotLoggedIn(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.IsPrintBanner = false
	cfg.AutoRenew = false
	m := NewManager(adapter.FromLegacy(nilGetStorage{}), cfg)
	t.Cleanup(m.CloseManager)

	assert.False(t, m.IsLogin(t.Context(), "made-up-token"))
}

// nilGetStorage is a v1 driver that reports a missing key as (nil, nil).
// nilGetStorage 是用 (nil, nil) 表示键不存在的 v1 驱动。
type nilGetStorage struct {
	adapter.LegacyStorage
}

func (nilGetStorage) Get(string) (any, error) { return nil, nil }
