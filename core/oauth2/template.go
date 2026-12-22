package oauth2

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

// OAuth2Template protocol helpers | OAuth2 模板（授权码等协议步骤）
type OAuth2Template struct {
	store  *store.Store // adds the key prefix | 负责添加键前缀
	loader DataLoader
}

// NewOAuth2Template constructs a template | 构造模板
func NewOAuth2Template(storage adapter.Storage, keyPrefix string, loader DataLoader) *OAuth2Template {
	return &OAuth2Template{
		store:  store.New(storage, keyPrefix),
		loader: loader,
	}
}

// CheckClientModel loads and validates client_id | 校验 client
func (t *OAuth2Template) CheckClientModel(clientID string) (*ClientModel, error) {
	if clientID == "" || t.loader == nil {
		return nil, fmt.Errorf("%w: client_id=%s", errs.ErrOAuth2InvalidClientID, clientID)
	}
	cm, err := t.loader.LoadClient(clientID)
	if err != nil {
		return nil, err
	}
	if cm == nil || cm.ClientID == "" {
		return nil, fmt.Errorf("%w: client_id=%s", errs.ErrOAuth2InvalidClientID, clientID)
	}
	return cm, nil
}

// CheckRedirectURI validates redirect_uri | 校验 redirect_uri
func (t *OAuth2Template) CheckRedirectURI(clientID, rawURL string) error {
	if !isHTTPURL(rawURL) {
		return fmt.Errorf("%w: redirect_uri=%s", errs.ErrOAuth2InvalidRedirectURI, rawURL)
	}
	u := rawURL
	if i := strings.IndexByte(u, '?'); i != -1 {
		u = u[:i]
	}
	if strings.ContainsRune(u, '@') {
		return fmt.Errorf("%w: redirect_uri=%s", errs.ErrOAuth2RedirectURIContainsAt, rawURL)
	}
	cm, err := t.CheckClientModel(clientID)
	if err != nil {
		return err
	}
	// Each entry follows utils.MatchRedirectURL | 每一项按 utils.MatchRedirectURL 匹配
	if !slices.ContainsFunc(cm.AllowRedirectURIs, func(pattern string) bool {
		return utils.MatchRedirectURL(pattern, rawURL)
	}) {
		return fmt.Errorf("%w: redirect_uri=%s", errs.ErrOAuth2IllegalRedirectURI, rawURL)
	}
	return nil
}

// CheckContractScope ensures requested scopes are contracted | 校验签约 scope
func (t *OAuth2Template) CheckContractScope(clientID string, scopes []string) error {
	cm, err := t.CheckClientModel(clientID)
	if err != nil {
		return err
	}
	for _, s := range scopes {
		if !containsStr(cm.ContractScopes, s) {
			return fmt.Errorf("%w: client_id=%s scope=%s", errs.ErrOAuth2ScopeNotContracted, clientID, s)
		}
	}
	return nil
}

// CheckClientCredential validates client_id and client_secret | 校验客户端密钥
func (t *OAuth2Template) CheckClientCredential(clientID, clientSecret string) error {
	cm, err := t.CheckClientModel(clientID)
	if err != nil {
		return err
	}
	if !secretMatches(cm.Public, cm.ClientSecret, clientSecret) {
		return errs.ErrOAuth2InvalidClientSecret
	}
	return nil
}

// CheckGrantType validates client allows grant_type | 校验 grant_type 是否允许
func (t *OAuth2Template) CheckGrantType(clientID, grantType string) error {
	cm, err := t.CheckClientModel(clientID)
	if err != nil {
		return err
	}
	// A public client proves nothing, so it cannot act on its own behalf.
	// 公开客户端无法证明身份，不能以自身名义取令牌。
	if cm.Public && grantType == "client_credentials" {
		return fmt.Errorf("%w: client_id=%s grant_type=%s", errs.ErrOAuth2GrantTypeNotAllowed, clientID, grantType)
	}
	if len(cm.GrantTypes) == 0 {
		return nil
	}
	if slices.Contains(cm.GrantTypes, grantType) {
		return nil
	}
	return fmt.Errorf("%w: client_id=%s grant_type=%s", errs.ErrOAuth2GrantTypeNotAllowed, clientID, grantType)
}

// HigherScopes scopes that always require consent UI | 高级 scope（需确认页）
func (t *OAuth2Template) HigherScopes() []string {
	return nil
}

// LowerScopes scopes ignored when deciding consent | 低级 scope（可忽略）
func (t *OAuth2Template) LowerScopes() []string {
	return nil
}

func (t *OAuth2Template) grantStorageKey(loginID, clientID string) string {
	return layout.OAuth2Grant(loginID, clientID)
}

// IsGrantScope reports whether scopes were already granted | 是否已授权 scope
func (t *OAuth2Template) IsGrantScope(ctx context.Context, loginID, clientID string, scopes []string) bool {
	if loginID == "" {
		return false
	}
	if len(scopes) == 0 {
		return true
	}
	saved, err := t.store.Get(ctx, t.grantStorageKey(loginID, clientID))
	if err != nil || saved == "" {
		return false
	}
	existing := strings.Split(saved, ",")
	for _, need := range scopes {
		if !containsStr(existing, strings.TrimSpace(need)) {
			return false
		}
	}
	return true
}

// SaveGrantScope persists granted scopes | 保存已授权 scope
func (t *OAuth2Template) SaveGrantScope(ctx context.Context, loginID, clientID string, scopes []string) error {
	key := t.grantStorageKey(loginID, clientID)
	// Writing over an unreadable grant would drop the scopes granted earlier.
	// 读不到就覆盖会丢掉之前授予的 scope。
	prev, err := t.store.Get(ctx, key)
	if err != nil && !errors.Is(err, adapter.ErrNotFound) {
		return err
	}
	merged := scopes
	if prev != "" {
		parts := strings.SplitSeq(prev, ",")
		for p := range parts {
			p = strings.TrimSpace(p)
			if p == "" || containsStr(merged, p) {
				continue
			}
			merged = append(merged, p)
		}
	}
	val := strings.Join(merged, ",")
	return t.store.Set(ctx, key, val, 0)
}

// IsNeedCarefulConfirm decides whether consent UI is required | 是否需要确认授权
func (t *OAuth2Template) IsNeedCarefulConfirm(ctx context.Context, loginID, clientID string, scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	if intersectStr(scopes, t.HigherScopes()) {
		return true
	}
	scopes = subtractStr(scopes, t.LowerScopes())
	if len(scopes) == 0 {
		return false
	}
	return !t.IsGrantScope(ctx, loginID, clientID, scopes)
}
