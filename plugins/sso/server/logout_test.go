package server

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/plugins/sso/client"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// Single logout signs out every device, and the client names itself when it
// redirects to the server.
// 单点登出撤销所有设备；客户端跳转到服务端时带上自己的标识。
func TestSingleLogoutCoversEveryDevice(t *testing.T) {
	m := manager.NewManager(memory.NewStorage(), nil)
	t.Cleanup(m.CloseManager)
	token, err := m.Login(t.Context(), "u", "web")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if err := NewTemplate(m, &Config{}).SsoLogout(t.Context(), "u"); err != nil {
		t.Fatalf("SsoLogout() error = %v", err)
	}
	if m.IsLogin(t.Context(), token) {
		t.Error("the web session survived single logout")
	}
}

func TestAuthURLNamesTheClient(t *testing.T) {
	tpl := client.NewTemplate(&client.Config{ServerURL: "https://sso.test", ClientID: "shop"})
	got := tpl.BuildServerAuthURL("https://shop.test/sso/login", "/")
	want := "https://sso.test/sso/auth?client=shop&redirect=https%3A%2F%2Fshop.test%2Fsso%2Flogin%3Fback%3D%252F"
	if got != want {
		t.Errorf("BuildServerAuthURL() = %s, want %s", got, want)
	}
}
