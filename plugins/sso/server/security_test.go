package server

import (
	"context"
	"net/url"
	"sync"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
)

type form struct {
	adapter.RequestContext
	path   string
	method string
	values url.Values
}

func (f form) GetPath() string               { return f.path }
func (f form) GetMethod() string             { return f.method }
func (f form) GetPostForm(key string) string { return f.values.Get(key) }
func (f form) Context() context.Context      { return context.Background() }

func post(t *testing.T, tpl *Template, path string, values url.Values) error {
	t.Helper()
	_, _, err := NewProcessor(tpl).Dispatch(form{path: path, method: "POST", values: values})
	return err
}

func TestSecurity_S1_LoginNeedsCredentialCheck(t *testing.T) {
	if err := post(t, serverTpl(t), "/sso/doLogin", url.Values{"name": {"admin"}}); err == nil {
		t.Fatal("doLogin signed in without any credential check")
	}
}

func TestSecurity_S2_UnsignedRequestsRefused(t *testing.T) {
	tpl := serverTpl(t)
	tpl.cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	token, err := tpl.mgr.Login(t.Context(), "u")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if err := post(t, tpl, "/sso/signout", url.Values{"loginId": {"u"}}); err == nil {
		t.Error("an unsigned signout was accepted")
	}
	if !tpl.mgr.IsLogin(t.Context(), token) {
		t.Error("an unsigned request signed the user out")
	}
}

func TestSecurity_S3_RedirectDefaultsToDeny(t *testing.T) {
	for _, tc := range []struct{ allow, target string }{
		{"", "https://evil.test/"},
		{"*", "https://evil.test/"},
		{"https://a.test*", "https://a.test.evil.test/"},
		{"https://a.test/cb*", "https://a.test/cbevil"},
		{"https://a.test/app/*", "https://a.test/app/../admin"},
		{"https://a.test/*", "https://a.test@evil.test/"},
		{"https://a.test/*", "javascript:alert(1)"},
	} {
		tpl := serverTpl(t)
		tpl.cfg.AllowURL = tc.allow
		if tpl.CheckRedirectURL(tc.target) == nil {
			t.Errorf("allow %q accepted %q", tc.allow, tc.target)
		}
	}
}

func TestSecurity_S3_TicketIsBoundToItsClient(t *testing.T) {
	tpl := serverTpl(t)
	ticket, err := tpl.CreateTicketAndSave(t.Context(), "cli", "u", "tk")
	if err != nil {
		t.Fatalf("CreateTicketAndSave() error = %v", err)
	}
	if _, err := tpl.CheckTicketAndDelete(t.Context(), ticket, "*"); err == nil {
		t.Error("client=* bypassed the client binding")
	}
	tpl.cfg.Clients = nil
	if _, err := tpl.CreateTicketAndSave(t.Context(), "any", "u", "tk"); err == nil {
		t.Error("a ticket was issued with no registered client")
	}
}

func TestSecurity_S8_TicketIsUsedOnce(t *testing.T) {
	tpl := serverTpl(t)
	for range 20 {
		ticket, err := tpl.CreateTicketAndSave(t.Context(), "cli", "u", "tk")
		if err != nil {
			t.Fatalf("CreateTicketAndSave() error = %v", err)
		}
		var (
			wg   sync.WaitGroup
			mu   sync.Mutex
			used int
		)
		for range 8 {
			wg.Go(func() {
				if _, err := tpl.CheckTicketAndDelete(t.Context(), ticket, "cli"); err == nil {
					mu.Lock()
					used++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if used != 1 {
			t.Fatalf("ticket consumed %d times, want 1", used)
		}
	}
}
