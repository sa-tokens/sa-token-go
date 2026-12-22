package granttype

import (
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
)

// AuthorizationCodeHandler authorization_code grant | 授权码模式
type AuthorizationCodeHandler struct{}

func (AuthorizationCodeHandler) Type() string { return "authorization_code" }

// Authorize exchanges code for tokens | 用 code 换 token
func (AuthorizationCodeHandler) Authorize(rc adapter.RequestContext, deps Deps) (*Result, error) {
	clientID := rc.GetPostForm("client_id")
	clientSecret := rc.GetPostForm("client_secret")
	code := rc.GetPostForm("code")
	redirectURI := rc.GetPostForm("redirect_uri")
	if code == "" {
		return nil, errs.ErrOAuth2ParamMissing("code")
	}
	if clientID == "" {
		return nil, errs.ErrOAuth2ParamMissing("client_id")
	}
	if err := deps.Template.CheckClientCredential(clientID, clientSecret); err != nil {
		return nil, err
	}
	if err := deps.Template.CheckGrantType(clientID, "authorization_code"); err != nil {
		return nil, err
	}
	tok, err := deps.Server.ConsumeAuthorizationCode(rc.Context(), code, clientID, clientSecret, redirectURI, rc.GetPostForm("code_verifier"))
	if err != nil {
		return nil, err
	}
	return &Result{Data: tok}, nil
}
