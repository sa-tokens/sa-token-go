package httpx_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// request carries only the token header | 只携带 Token 请求头
type request struct {
	adapter.RequestContext
	ctx   context.Context
	token string
}

func (r request) Context() context.Context { return r.ctx }
func (r request) GetHeader(string) string  { return r.token }
func (r request) GetCookie(string) string  { return "" }
func (r request) GetQuery(string) string   { return "" }

func TestGuards(t *testing.T) {
	mgr, err := core.New(memory.NewStorage())
	require.NoError(t, err)
	t.Cleanup(mgr.CloseManager)
	token, err := mgr.Login(t.Context(), "1000")
	require.NoError(t, err)
	require.NoError(t, mgr.SetPermissions(t.Context(), "1000", []string{"user:*"}))
	require.NoError(t, mgr.SetRoles(t.Context(), "1000", []string{"admin"}))

	signedIn := request{ctx: t.Context(), token: token}
	anonymous := request{ctx: t.Context()}
	check := func(ann *httpx.Annotation) httpx.Decision { return httpx.Check(signedIn, mgr, ann) }

	cases := map[string]struct {
		got    httpx.Decision
		status int
	}{
		"signed in":          {httpx.Authenticate(signedIn, mgr), http.StatusOK},
		"anonymous":          {httpx.Authenticate(anonymous, mgr), http.StatusUnauthorized},
		"no manager":         {httpx.Authenticate(signedIn, nil), http.StatusInternalServerError},
		"permission":         {httpx.RequirePermission(signedIn, mgr, "user:add"), http.StatusOK},
		"missing permission": {httpx.RequirePermission(signedIn, mgr, "order:add"), http.StatusForbidden},
		"missing role":       {httpx.RequireRole(signedIn, mgr, "root"), http.StatusForbidden},
		"ignore":             {httpx.Check(anonymous, mgr, &httpx.Annotation{Ignore: true}), http.StatusOK},
		"and fails": {check(&httpx.Annotation{CheckPermission: []string{"order:add"}, CheckRole: []string{"admin"},
			PermissionAndRoleOperation: core.PermissionAndRoleOperationAND}), http.StatusForbidden},
		"or passes": {check(&httpx.Annotation{CheckPermission: []string{"order:add"}, CheckRole: []string{"admin"},
			PermissionAndRoleOperation: core.PermissionAndRoleOperationOR}), http.StatusOK},
		"public path":    {httpx.PathAuth(anonymous, mgr, "/open", core.NewPathAuthConfig()), http.StatusOK},
		"nil path rules": {httpx.PathAuth(anonymous, mgr, "/any", nil), http.StatusUnauthorized},
	}
	for name, c := range cases {
		assert.Equal(t, c.status, c.got.Status, name)
		assert.Equal(t, c.status == http.StatusOK, c.got.Allow, name)
	}
}

func TestDeny(t *testing.T) {
	assert.Equal(t, http.StatusUnauthorized, httpx.Deny(core.ErrNotLogin).Status)
	assert.Equal(t, http.StatusUnauthorized, httpx.Deny(nil).Status)

	// Internal causes stay on the server | 内部原因不返回给客户端
	d := httpx.Deny(errors.New("dial tcp 10.0.0.1:6379: refused"))
	assert.Equal(t, http.StatusInternalServerError, d.Status)
	assert.NotContains(t, d.Message+d.Detail, "10.0.0.1")
	d = httpx.Deny(core.NewError(core.CodeServerError, "login failed", errors.New("redis at 10.0.0.1")))
	assert.NotContains(t, d.Message+d.Detail, "10.0.0.1")
}

func TestParseTagAndValidate(t *testing.T) {
	ann := httpx.ParseTag("role=admin|root, permission=user:add, mode=or")
	assert.Equal(t, []string{"admin", "root"}, ann.CheckRole)
	assert.Equal(t, core.PermissionAndRoleOperationOR, ann.PermissionAndRoleOperation)
	assert.NoError(t, ann.Validate())
	assert.Error(t, httpx.ParseTag("login,disable").Validate())
	assert.Error(t, httpx.ParseTag("role=admin,mode=AND").Validate())
}
