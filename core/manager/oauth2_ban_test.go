package manager

import (
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/oauth2"
)

// Banning an account ends its OAuth2 tokens and refuses new ones.
// 封禁账号会终止其 OAuth2 令牌并拒绝签发新令牌。
func TestSecurity_S29_DisableReachesOAuth2(t *testing.T) {
	m, _ := newReviewManager(t, func(*config.Config) {})
	server := m.GetOAuth2Server()
	err := server.RegisterClient(&oauth2.Client{ClientID: "c", ClientSecret: "s", RedirectURIs: []string{"https://a.test/cb"}})
	if err != nil {
		t.Fatalf("RegisterClient() error = %v", err)
	}
	issued, err := server.IssueAccessToken(t.Context(), "u", "c", nil)
	if err != nil {
		t.Fatalf("IssueAccessToken() error = %v", err)
	}
	token := issued.(*oauth2.AccessToken)

	if err := m.Disable(t.Context(), "u", time.Hour); err != nil {
		t.Fatalf("Disable() error = %v", err)
	}
	if _, err := server.ValidateAccessToken(t.Context(), token.Token); err == nil {
		t.Error("the access token outlived the ban")
	}
	if _, err := server.IssueAccessToken(t.Context(), "u", "c", nil); err == nil {
		t.Error("a banned account was issued a token")
	}
	if err := m.Untie(t.Context(), "u"); err != nil {
		t.Fatalf("Untie() error = %v", err)
	}
	if _, err := server.RefreshAccessToken(t.Context(), token.RefreshToken, "c", "s"); err == nil {
		t.Error("the refresh token survived the ban")
	}
}
