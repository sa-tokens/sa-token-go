package oauth2

// ClientModel extended OAuth2 client metadata | OAuth2 客户端模型（扩展字段）
type ClientModel struct {
	ClientID     string
	ClientSecret string
	// Public marks a client that cannot keep a secret; it must use PKCE.
	// Public 表示无法保密的客户端，必须使用 PKCE。
	Public            bool
	AllowRedirectURIs []string
	ContractScopes    []string
	GrantTypes        []string
}
