package oauth2

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sa-tokens/sa-token-go/storage/memory"
)

func secServer(t *testing.T) *OAuth2Server {
	t.Helper()
	s := NewOAuth2Server(memory.NewStorage(), "satoken:")
	err := s.RegisterClient(&Client{ClientID: "c", ClientSecret: "s", RedirectURIs: []string{"https://a.test/cb"}})
	if err != nil {
		t.Fatalf("RegisterClient() error = %v", err)
	}
	return s
}

func secCode(t *testing.T, s *OAuth2Server) string {
	t.Helper()
	code, err := s.GenerateAuthorizationCode(t.Context(), "c", "https://a.test/cb", "u", nil)
	if err != nil {
		t.Fatalf("GenerateAuthorizationCode() error = %v", err)
	}
	return code.Code
}

func secExchange(t *testing.T, s *OAuth2Server, code string) (*AccessToken, error) {
	t.Helper()
	return s.ExchangeCodeForToken(t.Context(), code, "c", "s", "https://a.test/cb")
}

func TestSecurity_S13_RefreshTokenIsSingleUse(t *testing.T) {
	s := secServer(t)
	first, err := secExchange(t, s, secCode(t, s))
	if err != nil {
		t.Fatalf("exchange error = %v", err)
	}
	if _, err := s.RefreshAccessToken(t.Context(), first.RefreshToken, "c", "s"); err != nil {
		t.Fatalf("RefreshAccessToken() error = %v", err)
	}
	if _, err := s.RefreshAccessToken(t.Context(), first.RefreshToken, "c", "s"); err == nil {
		t.Error("a used refresh token was accepted again")
	}
}

func TestSecurity_S13_ReusedCodeRevokesItsTokens(t *testing.T) {
	s := secServer(t)
	code := secCode(t, s)
	token, err := secExchange(t, s, code)
	if err != nil {
		t.Fatalf("exchange error = %v", err)
	}
	if _, err := secExchange(t, s, code); err == nil {
		t.Fatal("a code was exchanged twice")
	}
	if _, err := s.ValidateAccessToken(t.Context(), token.Token); err == nil {
		t.Error("the tokens of a replayed code are still valid")
	}
}

func TestSecurity_S8_CodeIsExchangedOnce(t *testing.T) {
	s := secServer(t)
	for range 20 {
		code := secCode(t, s)
		var (
			wg   sync.WaitGroup
			used atomic.Int32
		)
		for range 8 {
			wg.Go(func() {
				if _, err := secExchange(t, s, code); err == nil {
					used.Add(1)
				}
			})
		}
		wg.Wait()
		if got := used.Load(); got != 1 {
			t.Fatalf("code exchanged %d times, want 1", got)
		}
	}
}

func TestSecurity_S36_RefreshTokenCanBeRevoked(t *testing.T) {
	s := secServer(t)
	token, err := secExchange(t, s, secCode(t, s))
	if err != nil {
		t.Fatalf("exchange error = %v", err)
	}
	if err := s.RevokeToken(t.Context(), token.RefreshToken); err != nil {
		t.Fatalf("RevokeToken() error = %v", err)
	}
	if _, err := s.RefreshAccessToken(t.Context(), token.RefreshToken, "c", "s"); err == nil {
		t.Error("a revoked refresh token still works")
	}
	if _, err := s.ValidateAccessToken(t.Context(), token.Token); err == nil {
		t.Error("its access token still works")
	}
}

func TestSecurity_S13_ClientWithoutSecretIsRefused(t *testing.T) {
	loader := staticLoader{"c": {ClientID: "c", AllowRedirectURIs: []string{"https://a.test*"}}}
	tpl := NewOAuth2Template(memory.NewStorage(), "satoken:", loader)
	if tpl.CheckClientCredential("c", "anything") == nil {
		t.Error("a client with no secret accepted an arbitrary one")
	}
	if tpl.CheckRedirectURI("c", "https://a.test.evil.test/cb") == nil {
		t.Error("a wildcard matched another host")
	}
	if tpl.IsGrantScope(t.Context(), "", "c", []string{"openid"}) {
		t.Error("an anonymous caller counts as having granted the scope")
	}
}

// A public client exchanges its code only with the matching verifier.
// 公开客户端只有带匹配的 verifier 才能换到令牌。
func TestSecurity_S13_PublicClientNeedsPKCE(t *testing.T) {
	s := secServer(t)
	if err := s.RegisterClient(&Client{ClientID: "app", Public: true, RedirectURIs: []string{"https://a.test/cb"}}); err != nil {
		t.Fatalf("RegisterClient() error = %v", err)
	}
	if _, err := s.GenerateAuthorizationCode(t.Context(), "app", "https://a.test/cb", "u", nil); err == nil {
		t.Error("a public client got a code without a challenge")
	}
	code, err := s.GenerateAuthorizationCodeWithPKCE(t.Context(), "app", "https://a.test/cb", "u", nil, S256Challenge("v1"))
	if err != nil {
		t.Fatalf("GenerateAuthorizationCodeWithPKCE() error = %v", err)
	}
	exchange := func(secret, verifier string) error {
		_, err := s.ExchangeCodeWithVerifier(t.Context(), code.Code, "app", secret, "https://a.test/cb", verifier)
		return err
	}
	if exchange("", "wrong") == nil || exchange("guess", "v1") == nil {
		t.Fatal("exchange succeeded with a wrong verifier or an unexpected secret")
	}
	if err := exchange("", "v1"); err != nil {
		t.Errorf("exchange with the right verifier = %v", err)
	}
}
