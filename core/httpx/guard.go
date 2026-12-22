package httpx

import (
	"errors"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// Authenticate requires the caller to be signed in.
// Authenticate 要求调用方已登录。
func Authenticate(rc adapter.RequestContext, mgr *core.Manager) Decision {
	if mgr == nil {
		return Deny(core.ErrNotInitialized)
	}
	token := core.ReadTokenFromRequest(rc, mgr)
	if token == "" {
		return Deny(core.NewNotLoginError())
	}
	if ok, err := mgr.CheckLoginWithState(rc.Context(), token); !ok {
		// A ban or an outage is reported as such; anything else only as "not
		// logged in".
		// 封禁和存储故障如实返回，其余一律按未登录处理。
		if errors.Is(err, core.ErrAccountDisabled) || errors.Is(err, core.ErrStorageUnavailable) {
			return Deny(err)
		}
		return Deny(core.NewNotLoginError())
	}
	loginID, err := mgr.GetLoginID(rc.Context(), token)
	if err != nil {
		return Deny(err)
	}
	return allow(loginID)
}

// RequirePermission requires a signed-in caller that holds permission.
// RequirePermission 要求调用方已登录并拥有指定权限。
func RequirePermission(rc adapter.RequestContext, mgr *core.Manager, permission string) Decision {
	d := Authenticate(rc, mgr)
	if d.Allow && !mgr.HasPermission(rc.Context(), d.LoginID, permission) {
		return Deny(core.NewPermissionDeniedError(permission))
	}
	return d
}

// RequireRole requires a signed-in caller that holds role.
// RequireRole 要求调用方已登录并拥有指定角色。
func RequireRole(rc adapter.RequestContext, mgr *core.Manager, role string) Decision {
	d := Authenticate(rc, mgr)
	if d.Allow && !mgr.HasRole(rc.Context(), d.LoginID, role) {
		return Deny(core.NewRoleDeniedError(role))
	}
	return d
}

// PathAuth applies the path rules of cfg. An allowed request may be anonymous,
// with an empty LoginID. A nil cfg protects every path.
// PathAuth 按 cfg 的路径规则判定。放行的请求可能是匿名的（LoginID 为空）。cfg 为 nil 时保护全部路径。
func PathAuth(rc adapter.RequestContext, mgr *core.Manager, path string, cfg *core.PathAuthConfig) Decision {
	if mgr == nil {
		return Deny(core.ErrNotInitialized)
	}
	if cfg == nil {
		cfg = core.NewPathAuthConfig().SetInclude([]string{"/**"})
	}
	token := core.ReadTokenFromRequest(rc, mgr)
	result := core.ProcessAuth(rc.Context(), path, token, cfg, mgr)
	if result.ShouldReject() {
		return Deny(core.NewPathAuthRequiredError(path))
	}
	if result.IsValid {
		return allow(result.LoginID())
	}
	return allow("")
}

// Logout signs out the token the request carries, on whatever device it was
// issued, and expires the token cookie when cookies are read.
// Logout 登出请求所带的 Token（无论在哪个设备签发）；启用 Cookie 读取时同时让 Cookie 过期。
func Logout(rc adapter.RequestContext, mgr *core.Manager) Decision {
	d := Authenticate(rc, mgr)
	if !d.Allow {
		return d
	}
	if err := mgr.LogoutByToken(rc.Context(), core.ReadTokenFromRequest(rc, mgr)); err != nil {
		return Deny(core.NewError(core.CodeServerError, "logout failed", err))
	}
	if cfg := mgr.GetConfig(); cfg.IsReadCookie {
		options := &adapter.CookieOptions{Name: cfg.TokenName, MaxAge: -1, Path: "/", HttpOnly: true}
		if c := cfg.CookieConfig; c != nil {
			options.Path, options.Domain, options.Secure = c.Path, c.Domain, c.Secure
			options.HttpOnly, options.SameSite = c.HttpOnly, string(c.SameSite)
		}
		rc.SetCookieWithOptions(options)
	}
	return d
}

func allow(loginID string) Decision {
	return Decision{Allow: true, Status: http.StatusOK, Code: core.CodeSuccess, LoginID: loginID}
}
