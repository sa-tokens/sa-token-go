package manager

import (
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/errs"
)

// badSegments would change the meaning of a key or a SCAN pattern.
// badSegments 中的值会改变键或 SCAN 模式的含义。
var badSegments = []string{"*", "a?b", "a[1]", "a]", `a\b`, "a\nb", "a\x00"}

func TestLogin_RejectsUnsafeSegments(t *testing.T) {
	m, _ := newCharManager(t, nil)

	for _, id := range append([]string{""}, badSegments...) {
		if _, err := m.Login(t.Context(), id); !errors.Is(err, errs.ErrInvalidLoginID) {
			t.Errorf("Login(%q) error = %v, want ErrInvalidLoginID", id, err)
		}
		if _, err := m.LoginRememberMe(t.Context(), id); !errors.Is(err, errs.ErrInvalidLoginID) {
			t.Errorf("LoginRememberMe(%q) error = %v, want ErrInvalidLoginID", id, err)
		}
	}
	for _, device := range append([]string{"a:b"}, badSegments...) {
		if _, err := m.Login(t.Context(), "u1", device); !errors.Is(err, errs.ErrInvalidDevice) {
			t.Errorf("Login(u1, %q) error = %v, want ErrInvalidDevice", device, err)
		}
		if _, err := m.LoginRememberMe(t.Context(), "u1", device); !errors.Is(err, errs.ErrInvalidDevice) {
			t.Errorf("LoginRememberMe(u1, %q) error = %v, want ErrInvalidDevice", device, err)
		}
	}
	for _, id := range []string{"a:b", "user@example.com", "张三", "a b", "a/b"} {
		if _, err := m.Login(t.Context(), id); err != nil {
			t.Errorf("Login(%q) error = %v, want nil", id, err)
		}
	}
}

func TestAccountPattern_RejectsWildcard(t *testing.T) {
	m, _ := newCharManager(t, nil)
	tok, err := m.Login(t.Context(), "victim")
	if err != nil {
		t.Fatal(err)
	}

	if err := m.Disable(t.Context(), "*", 0); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("Disable(*) error = %v, want ErrInvalidLoginID", err)
	}
	if _, err := m.GetTokenValueListByLoginID(t.Context(), "*"); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("GetTokenValueListByLoginID(*) error = %v, want ErrInvalidLoginID", err)
	}
	if _, err := m.GetTerminalListByLoginID(t.Context(), "*"); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("GetTerminalListByLoginID(*) error = %v, want ErrInvalidLoginID", err)
	}
	if !m.IsLogin(t.Context(), tok) {
		t.Error("a wildcard operation logged out another account")
	}
}

// Without the check, device "b:web" of account "a" addresses account "a:b".
// 不做校验时，账号 "a" 的设备 "b:web" 指向的是账号 "a:b"。
func TestDeviceWithColon_CannotReachAnotherAccount(t *testing.T) {
	m, _ := newCharManager(t, nil)
	tok, err := m.Login(t.Context(), "a:b", "web")
	if err != nil {
		t.Fatal(err)
	}

	ops := map[string]func() error{
		"Logout":   func() error { return m.Logout(t.Context(), "a", "b:web") },
		"Kickout":  func() error { return m.Kickout(t.Context(), "a", "b:web") },
		"Replaced": func() error { return m.Replaced(t.Context(), "a", "b:web") },
		"GetTokenValue": func() error {
			_, err := m.GetTokenValue(t.Context(), "a", "b:web")
			return err
		},
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, errs.ErrInvalidDevice) {
			t.Errorf("%s error = %v, want ErrInvalidDevice", name, err)
		}
	}
	if !m.IsLogin(t.Context(), tok) {
		t.Error("account a:b was affected")
	}
}

func TestWritePaths_RejectUnsafeSegments(t *testing.T) {
	m, _ := newCharManager(t, nil)
	tok, err := m.Login(t.Context(), "u1")
	if err != nil {
		t.Fatal(err)
	}

	if err := m.SetPermissions(t.Context(), "*", []string{"x"}); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("SetPermissions error = %v", err)
	}
	if err := m.SetRoles(t.Context(), "*", []string{"x"}); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("SetRoles error = %v", err)
	}
	if err := m.DisableLevel(t.Context(), "*", "pay", 1, 0); !errors.Is(err, errs.ErrInvalidLoginID) {
		t.Errorf("DisableLevel loginID error = %v", err)
	}
	if err := m.DisableLevel(t.Context(), "u1", "*", 1, 0); !errors.Is(err, errs.ErrInvalidService) {
		t.Errorf("DisableLevel service error = %v", err)
	}
	if err := m.OpenSafe(t.Context(), tok, "*", 60); !errors.Is(err, errs.ErrInvalidService) {
		t.Errorf("OpenSafe error = %v", err)
	}
}

// Cleanup must keep working for identifiers stored before validation existed.
// 校验引入之前写入的标识，清理操作必须仍然可用。
func TestCleanup_AcceptsLegacyLoginID(t *testing.T) {
	m, _ := newCharManager(t, nil)

	if err := m.Untie(t.Context(), "a*b"); err != nil {
		t.Errorf("Untie error = %v", err)
	}
	if err := m.UntieDisableServices(t.Context(), "a*b", "pay"); err != nil {
		t.Errorf("UntieDisableServices error = %v", err)
	}
	if err := m.Logout(t.Context(), "a*b"); err != nil {
		t.Errorf("Logout error = %v", err)
	}
}

func TestTokenSession_RejectsUnsafeForeignToken(t *testing.T) {
	m, _ := newCharManager(t, nil)
	m.GetConfig().TokenSessionCheckLogin = false

	if _, err := m.GetTokenSession(t.Context(), "x*", true); !errors.Is(err, errs.ErrTokenSessionInvalidToken) {
		t.Errorf("GetTokenSession error = %v, want ErrTokenSessionInvalidToken", err)
	}
}
