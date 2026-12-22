package stputil

import (
	"errors"
	"sync"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

type userID int64

// String must not influence the identity | String 方法不得影响身份
func (userID) String() string { return "someone else" }

func testManager(t *testing.T) *manager.Manager {
	t.Helper()
	mgr := manager.NewManager(memory.NewStorage(), config.DefaultConfig())
	t.Cleanup(mgr.CloseManager)
	return mgr
}

// A named id type is formatted by its value.
// 命名的 ID 类型按数值格式化。
func TestLoginNamedType(t *testing.T) {
	previous := GetStpLogic()
	SetStpLogic(nil)
	t.Cleanup(func() { SetStpLogic(previous) })
	SetManager(testManager(t))

	token, err := Login(userID(42))
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	got, err := GetLoginID(token)
	if err != nil || got != "42" {
		t.Fatalf("GetLoginID() = %q, %v; want \"42\"", got, err)
	}
}

// Registered account systems do not share logins.
// 不同账号体系之间的登录互不相通。
func TestRegisterAndType(t *testing.T) {
	Register("admin", testManager(t))
	Register("user", testManager(t))
	t.Cleanup(func() { Register("admin", nil); Register("user", nil) })

	token, err := Type("admin").Login("1")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if !Type("admin").IsLogin(token) || Type("user").IsLogin(token) {
		t.Fatal("token must be valid for admin only")
	}
	if _, err := Type("missing").Login("1"); !errors.Is(err, errs.ErrNotInitialized) {
		t.Fatalf("Type(missing).Login() error = %v, want ErrNotInitialized", err)
	}
}

// An anonymous inner middleware keeps the identity recorded before it.
// 内层匿名放行不会抹掉已记录的身份。
func TestFromContext(t *testing.T) {
	if _, ok := FromContext(t.Context()); ok {
		t.Fatal("FromContext(Background) reported an identity")
	}
	ctx := NewContext(NewContext(t.Context(), "7"), "")
	if id, ok := FromContext(ctx); !ok || id != "7" {
		t.Fatalf("FromContext() = %q, %v; want \"7\"", id, ok)
	}
	if id, _ := FromContext(SwitchTo(ctx, 8)); id != "8" {
		t.Fatalf("FromContext(switched) = %q, want \"8\"", id)
	}
}

// Installing and using the default Manager concurrently is race free.
// 并发安装与使用默认 Manager 没有数据竞争。
func TestConcurrentSetManager(t *testing.T) {
	previous := GetStpLogic()
	SetStpLogic(nil)
	t.Cleanup(func() { SetStpLogic(previous) })
	mgr := testManager(t)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { SetManager(mgr) })
		wg.Go(func() { IsLogin("nothing") })
	}
	wg.Wait()
}
