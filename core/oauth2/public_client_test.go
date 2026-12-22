package oauth2

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/storage/memory"
)

type publicLoader struct{}

func (publicLoader) LoadClient(id string) (*ClientModel, error) {
	return &ClientModel{ClientID: id, Public: true}, nil
}

// A public client proves nothing about itself, so it gets no token of its own.
// 公开客户端无法证明自己的身份，不能为它自身签发令牌。
func TestSecurity_S13_PublicClientHasNoClientCredentials(t *testing.T) {
	tpl := NewOAuth2Template(memory.NewStorage(), "", publicLoader{})
	if err := tpl.CheckGrantType("spa", "client_credentials"); err == nil {
		t.Error("client_credentials allowed for a public client")
	}
}
