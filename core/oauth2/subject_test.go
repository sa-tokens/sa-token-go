package oauth2

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// A client credentials token names the client as subject and cannot be refreshed.
// 客户端模式令牌以客户端为主体，且不能刷新。
func TestClientTokenSubject(t *testing.T) {
	s := NewOAuth2Server(memory.NewStorage(), "satoken:")
	issued, err := s.IssueClientToken(t.Context(), "svc", nil)
	if err != nil {
		t.Fatalf("IssueClientToken() error = %v", err)
	}
	token, ok := issued.(*AccessToken)
	if !ok {
		t.Fatalf("IssueClientToken() returned %T", issued)
	}
	got, err := s.ValidateAccessToken(t.Context(), token.Token)
	if err != nil {
		t.Fatalf("ValidateAccessToken() error = %v", err)
	}
	if got.SubjectType != SubjectClient || got.RefreshToken != "" {
		t.Errorf("SubjectType = %q, RefreshToken = %q; want client and none", got.SubjectType, got.RefreshToken)
	}
	if err := s.RevokeToken(t.Context(), token.Token); err != nil {
		t.Errorf("RevokeToken() error = %v", err)
	}
}
