---
name: sa-token-go
description: Add or modify authentication and authorization in a Go service with sa-token-go (login, token, JWT, logout, kickout, ban, roles, permissions, session, refresh token, API key, request signing, events, OAuth2 server, SSO) on gin, echo, fiber, chi, goframe, go-zero, hertz, iris or kratos, with Redis or memory storage. 用 sa-token-go 做登录认证与权限鉴权时使用。
---

# sa-token-go (v0.3.0+, Go 1.26+)

Module root `github.com/sa-tokens/sa-token-go`. Talk to the user in their language.

## Rules

1. Business calls use `stputil.*` only. The integration package (`sagin`, …) is only for HTTP glue: `NewPlugin`, route checks, `GetTokenFromCtx`, `NewXxxContext`. Never call its re-exports such as `sagin.Login`.
2. No wrapper functions, services or interfaces around `stputil`. Call it where needed.
3. Never check twice. See "What each call already checks".
4. Only APIs listed here. Anything else: read the source first, do not guess.
5. Do steps 1→5 in order. Do not write code before step 2 is answered.

## 1. Detect

Read `go.mod` (and the router setup):

| Dependency | Integration (`integrations/…`) |
|---|---|
| `gin-gonic/gin` | `gin` |
| `labstack/echo/v4` | `echo` |
| `gofiber/fiber/v2` / `v3` | `fiber` / `fiberv3` |
| `go-chi/chi` | `chi` |
| `gogf/gf/v2` | `gf` |
| `zeromicro/go-zero` | `go-zero` |
| `cloudwego/hertz` | `hertz` |
| `kataras/iris/v12` | `iris` |
| `go-kratos/kratos/v2` | `kratos` |

Storage: a Redis client in `go.mod`/config → `storage/redis` (server 6.2+). Otherwise ask; `storage/memory` is for dev and single instance only (data is lost on restart).
Framework not found or several found: ask.

## 2. Ask, then confirm

Ask once, all together, showing the default. "Default" is a valid answer.

| # | Question | Field (Builder method) | Default | Options |
|---|---|---|---|---|
| 1 | Token style | `TokenStyle` | `uuid` | `simple` `random32` `random64` `random128` `jwt` `hash` `timestamp` `tik` (jwt: read "JWT" below) |
| 2 | Token name (header/cookie/query key) | `TokenName` | `satoken` | e.g. `Authorization` |
| 3 | Header prefix | `TokenPrefix` | none | e.g. `"Bearer "` |
| 4 | Where to read the token | `IsReadHeader` `IsReadCookie` `IsReadQuery` | true / false / false | query leaks into logs |
| 5 | Lifetime, seconds | `Timeout` | 2592000 (30d) | `-1` never |
| 6 | Idle freeze, seconds | `ActiveTimeout` | -1 (off) | |
| 7 | Same account, many logins? | `IsConcurrent` `IsShare` `MaxLoginCount` | true / true / 12 | `IsShare`: same device reuses one token, and `MaxLoginCount` applies only when false. `IsConcurrent=false`: new login replaces the old |
| 8 | Separate by platform? | see below | no | device / account system |
| 9 | Where do roles and permissions come from? | — | stored by `stputil` | or your database (`StpInterface`) |
| 10 | Refresh tokens? | `RefreshAccessTimeout` `RefreshTokenTimeout` `RefreshReuseGrace` | off (if on: 7200 / 2592000 / 10) | |

Question 8, explain the difference:
- **Device** (web/app/mini): same users, one Manager. Pass it to login: `stputil.Login(id, "app")`.
- **Account system** (users vs admins, separate ids): one Manager each with a unique `KeyPrefix`. See "Account systems".

Then print a table of the final config, marking each value *chosen* or *default*, including these unasked defaults: `AutoRenew=true` (renews below half of `Timeout`), `KeyPrefix="satoken:"`, `IsPrintBanner=true`, `IsLog=false`, `ReplacedRange=CURR_DEVICE`, `OverflowLogoutMode=LOGOUT`, `RememberMeTimeout=7776000`. Wait for confirmation.

Ask only if the project needs it: cookie attributes, API keys / request signing, events (audit log), OAuth2 server, SSO.

## 3. Install

```bash
go get github.com/sa-tokens/sa-token-go/stputil@latest
go get github.com/sa-tokens/sa-token-go/integrations/<name>@latest
go get github.com/sa-tokens/sa-token-go/storage/<memory|redis>@latest
```
Check `go.mod` shows v0.3.0 or later. v0.2.x has a different API: stop and tell the user.

## 4. Init (once, in startup)

Set only the values that differ from the defaults.

```go
import (
	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/storage/redis" // or storage/memory
	"github.com/sa-tokens/sa-token-go/stputil"
)

store, err := redis.NewStorage(os.Getenv("REDIS_URL")) // redis://:pass@host:6379/0
// memory: store := memory.NewStorage()
// existing *redis.Client (go-redis/v9): store := redis.NewStorageFromClient(client)
if err != nil {
	log.Fatal(err)
}
mgr, err := core.NewBuilder().
	Storage(store).
	TokenName("Authorization").
	TokenPrefix("Bearer ").
	Timeout(86400).
	Build()
if err != nil {
	log.Fatal(err)
}
stputil.SetManager(mgr)
defer stputil.CloseManager()
```
Secrets come from env or the project's config, never literals.

## 5. Protect routes

```go
p := sagin.NewPlugin(mgr) // sagin "github.com/sa-tokens/sa-token-go/integrations/gin"
```
Same methods on every plugin except kratos: `AuthMiddleware()`, `PermissionRequired(perm)`, `RoleRequired(role)`, `PathAuthMiddleware(cfg)`, `TokenInterceptor()`. The `*Required` ones already require login: do not stack `AuthMiddleware` under them for that purpose.

| Framework | Mount | Login id in handler: `stputil.FromContext(…)` |
|---|---|---|
| gin | `r.Group("/api", p.AuthMiddleware())` | `c.Request.Context()` |
| echo | `e.Group("/api", p.AuthMiddleware())` | `c.Request().Context()` |
| fiber | `app.Group("/api", p.AuthMiddleware())` | `c.UserContext()` |
| fiberv3 | `app.Group("/api", p.AuthMiddleware())` | `c.Context()` |
| chi | `r.Group(func(r chi.Router) { r.Use(p.AuthMiddleware()) })` | `r.Context()` |
| gf | `g.Middleware(p.AuthMiddleware())` | `r.Context()` |
| go-zero | `rest.WithMiddlewares([]rest.Middleware{p.AuthMiddleware()}, routes...)` | `r.Context()` |
| hertz | `h.Group("/api", p.AuthMiddleware())` | the handler's `ctx` |
| iris | `app.Party("/api", p.AuthMiddleware())` | `c.Request().Context()` |

Kratos:
```go
p := sakratos.NewPlugin(mgr)
p.ExactMatcher(v1.OperationXxx).RequireLogin().RequirePermission("user:read").Build()
srv := http.NewServer(http.Middleware(p.Server()))
// handler: id, ok := stputil.FromContext(ctx)
```

Path rules instead of groups:
```go
r.Use(p.PathAuthMiddleware(core.NewPathAuthConfig().
	SetInclude([]string{"/**"}).SetExclude([]string{"/login", "/refresh"})))
```

Behind a middleware the caller is verified. Just read the id:
```go
id, _ := stputil.FromContext(c.Request.Context())
```
Need the raw token (logout, token session)? Mount `p.TokenInterceptor()` before the auth middleware, then `sagin.GetTokenFromCtx(c)` (chi/go-zero: pass `r`; kratos: `ctx`).

Per-route checks without a plugin instance use the `SetManager` one. Within one call, any listed value passes.

| Integration | Login / role / permission |
|---|---|
| gin, hertz, iris | `sagin.CheckLogin()` `sagin.CheckRole("admin","ops")` `sagin.CheckPermission("user:add")` |
| echo, fiber, fiberv3, chi, gf, go-zero | `CheckLoginMiddleware()` `CheckRoleMiddleware(…)` `CheckPermissionMiddleware(…)` |

```go
r.POST("/users", sagin.CheckPermission("user:add"), createUser)
r.Use(p.GetHandler(nil, sagin.ParseTag("role=admin|ops,permission=user:add,mode=OR"))) // another account system; mode=AND|OR
```
`sagin.CheckPermissionRoleAnd/Or(perms, roles)` exist on gin only. `ParseTag`: gin; elsewhere build `&saxxx.Annotation{…}`.

## What each call already checks

| Call | Includes | So do not add |
|---|---|---|
| any auth middleware | token read, login, ban, idle | `IsLogin` / `CheckLogin` |
| `GetLoginID(tk)` | login, ban, idle, renew | `IsLogin` before it |
| `CheckPermission*(tk,…)` `CheckRole*(tk,…)` | `GetLoginID` + grant | `CheckLogin`, `CheckDisable` |
| `GetPermissionList(tk)` `GetRoleList(tk)` `CheckDisable(tk)` | `GetLoginID` | `CheckLogin` |
| `HasPermission(id,…)` `HasRole(id,…)` | grant only, **no login check** | use only with an id already verified |
| `Login(id)` | rejects banned accounts | `IsDisable` before it |
| `Disable(id,d)` | signs the account out | `Logout`/`Kickout` after it |

## JWT

`TokenStyle(core.TokenStyleJWT).JwtSecretKey(os.Getenv("JWT_SECRET"))`, HS256, key ≥32 bytes. Claims: `loginId`, `device`, `iat`, `jti`, `exp` (absent if never expiring). All `stputil` calls stay the same.

It is a JWT-formatted **session token**, not stateless auth:
- Every check still reads storage, so logout, kickout and ban work. Storage is required.
- `exp` is the lifetime at issue (`Timeout`, `RememberMeTimeout` or `RefreshAccessTimeout`). `AutoRenew` and `RenewTimeout` extend the server-side lifetime, **not** `exp`.
- So a service that only verifies the signature accepts logged-out and banned tokens until `exp`, and rejects renewed ones after it. Tell the user; verify through this service, or keep `Timeout` short.
- No custom claims. Put extra data in the session.

Read claims (signature and `exp` only, no login check):
```go
claims, err := core.NewTokenGenerator(mgr.GetConfig()).ParseJWT(tk) // claims["loginId"]
```

## Other config

Builder methods not asked in step 2:
- Cookie: `CookieDomain` `CookiePath` `CookieSecure(true)` `CookieHttpOnly` `CookieSameSite(config.SameSiteStrict|Lax|None)` (`core/config`) `CookieMaxAge`; `CookieAutoFillPrefix` when the cookie holds the token without `TokenPrefix`.
- Logins: `ReplacedRange(config.ReplacedAllDevices)` `OverflowLogoutMode(config.OverflowKickout)` (package `core/config`) · `RememberMeTimeout` · `UnlimitedLogin()` · `NeverExpire()`
- Renewal: `AutoRenew(false)` · `MaxRefresh` (renew when less remains) · `RenewInterval`
- Misc: `IsLog(true)` + `Logger(*slog.Logger)` · `IsPrintBanner(false)` · `KeyPrefix` · `SafeAuthDefaultService` · `SameTokenTimeout`

## API by task (`stputil.`)

`id` = string or any int. `tk` = token string. Handle every returned `error`.

**Login / logout**
```go
tk, err := stputil.Login(id)                  // or Login(id, "app")
tk, err := stputil.LoginRememberMe(id, "web")
err = stputil.LogoutByToken(tk)               // current session
err = stputil.Logout(id, "app")               // one device
err = stputil.Kickout(id, "app")              // caller later gets "kicked out"
err = stputil.KickoutByToken(tk)
```
`Logout(id)` / `Kickout(id)` without a device affect only device `"default"`. All devices:
```go
devices, err := stputil.GetTerminalListByLoginID(id)
for _, d := range devices { err = errors.Join(err, stputil.Logout(id, d)) }
```
`Login` returns a token only. With `IsReadCookie`, set the cookie yourself (name = `TokenName`, HttpOnly, Secure, SameSite).

**Token queries**: `IsLogin(tk) bool` (only when anonymous is allowed) · `GetLoginID(tk)` · `GetTokenInfo(tk)` · `GetTokenTimeout(tk)` (seconds) · `GetTokenValueList(id)` · `GetSessionCount(id)` · `RenewTimeout(tk, sec)` · `GetLoginDeviceType(tk)`

**Roles and permissions** (`*` wildcard: `user:*`)
```go
err = stputil.SetPermissions(id, []string{"user:read"}) // after Login; kept in the account session
err = stputil.SetRoles(id, []string{"admin"})
err = stputil.CheckPermission(tk, "user:read")
err = stputil.CheckPermissionAnd(tk, []string{"a", "b"}) // …Or, CheckRole, CheckRoleAnd, CheckRoleOr
```
Database-backed, instead of `Set*`:
```go
type perms struct{ stputil.DefaultStpInterface }

func (perms) GetPermissionList(loginID, loginType string) []string { return db.Permissions(loginID) }
func (perms) GetRoleList(loginID, loginType string) []string       { return db.Roles(loginID) }

stputil.SetStpInterface(&perms{}) // or Builder .StpInterface(&perms{}); the pointer is required
```
Called on every check: cache in it if the query is slow.
`GetPermissionList`/`GetRoleList`/`GetPermissions`/`GetRoles` return **only** what `Set*` stored, not `StpInterface` data: with a database source, list from the database.

**Ban**
```go
err = stputil.Disable(id, time.Hour) // 0 = forever
err = stputil.Untie(id)
banned := stputil.IsDisable(id)
err = stputil.DisableLevel(id, "comment", 2, time.Hour) // feature ban
err = stputil.CheckDisableLevel(id, "comment", 1)       // fails if level >= 1
```

**Session** (per account; `GetTokenSessionOrCreate(tk)` = per token)
```go
s, err := stputil.GetSession(id)
err = s.Set(ctx, "nickname", "tom")
name := s.GetString("nickname") // GetInt GetInt64 GetBool Get
err = s.Delete(ctx, "nickname")
```

**Second-level auth** (before sensitive actions; verify the password first)
```go
err = stputil.OpenSafe(tk, "pay", 300)
err = stputil.CheckSafe(tk, "pay")
```

**Refresh token**
```go
pair, err := stputil.LoginWithRefreshToken(id, "app") // .AccessToken .RefreshToken
pair, err = stputil.RefreshAccessToken(oldRefresh)    // public route; store the new pair
err = stputil.RevokeRefreshToken(refresh)             // also ends its access token
```
These access tokens live `RefreshAccessTimeout` and never auto-renew.

**More session control**
```go
err = stputil.Replaced(id, "app")          // or ReplacedByToken(tk): caller gets "replaced"
err = stputil.LoginByToken(id, tk)         // renew an existing token of this account
err = stputil.RenewTimeout(tk, 3600)
err = stputil.UpdateLastActiveToNow(tk)    // with ActiveTimeout
err = stputil.UntieDisable(id, "comment")
level := stputil.GetDisableLevel(id, "comment")
sec, err := stputil.GetDisableTime(id)     // seconds left
err = stputil.AddTrustDeviceID(id, devID)  // after second-level auth
trusted := stputil.IsTrustDeviceID(id, devID)
s, err := stputil.GetAnonTokenSession(anonToken, rc) // before login; rc = saxxx.NewXxxContext(…)
```

**API keys** (long-lived, for scripts and partners; middleware does not accept them, check in your handler)
```go
k, err := stputil.CreateApiKey(id, "ci", 86400*90, "") // k.Key, show once; 0 = no expiry
info, err := stputil.VerifyApiKey(key)                  // info.LoginID
err = stputil.DisableApiKey(key)                        // EnableApiKey, DeleteApiKey, GetApiKeyInfo
```

**One-time token** (email links, download links)
```go
t, err := stputil.CreateTempToken(id, 600, "reset-password") // t.Token
info, err := stputil.VerifyTempToken(token)                  // consumes it; check info.Extra
```
`GetTempTokenInfo` reads without consuming; `DeleteTempToken` revokes. `GenerateNonce()` / `VerifyNonce(n) bool`: single use.

**Signed requests** (HMAC-SHA256, replay-protected)
```go
// caller: sign the params plus timestamp (unix seconds) and nonce
sig := stputil.Sign(map[string]string{"amount": "10", "timestamp": ts, "nonce": n}, secret)
// receiver: params without timestamp and nonce
err = stputil.VerifySign(map[string]string{"amount": "10"}, secret, ts, n, sig, 300)
```

**Service-to-service token** (shared storage and `KeyPrefix`)
```go
same, err := stputil.GetSameToken()   // caller adds it to a header
err = stputil.CheckSameToken(same)    // callee; RefreshSameToken rotates
```

**Request context** (cancellation reaches storage): `stputil.WithContext(ctx).CheckPermission(tk, "a")`

**Admin search**: `SearchTokenValue` `SearchSessionID` `SearchTokenSessionID` `(kw, start, size, asc)`, start+size ≤ 10000.

`SetTokenTag`/`GetTokenTag` are not implemented; use `GetTokenSessionOrCreate(tk)`.

## Events

```go
mgr.RegisterFunc(core.EventLogin, func(e *core.EventData) { // e.LoginID e.Device e.Token
	slog.Info("login", "id", e.LoginID, "device", e.Device) // never log e.Token
})
```
Only these fire: `core.EventLogin` `EventLogout` `EventKickout`, and `listener.EventReplaced` `EventRefresh` (`core/listener`). Ban, renew, session and permission events are declared but **never fire**: log those at the call site.

## OAuth2 server

`srv := stputil.GetOAuth2Server()`. Authorization code flow, your own handlers:
```go
err = srv.RegisterClient(&core.OAuth2Client{ClientID: "web", ClientSecret: secret,
	RedirectURIs: []string{"https://app/cb"}, Scopes: []string{"read"},
	GrantTypes: []core.OAuth2GrantType{core.GrantTypeAuthorizationCode, core.GrantTypeRefreshToken}})
// authorize: the user is signed in and has consented
ac, err := srv.GenerateAuthorizationCodeWithPKCE(ctx, "web", "https://app/cb", userID, []string{"read"}, challenge)
// token endpoint
at, err := srv.ExchangeCodeWithVerifier(ctx, ac.Code, "web", secret, "https://app/cb", verifier) // at.Token at.RefreshToken
at, err = srv.RefreshAccessToken(ctx, at.RefreshToken, "web", secret)
// resource server
got, err := srv.ValidateAccessToken(ctx, at.Token) // got.UserID got.Scopes got.SubjectType ("user"|"client")
err = srv.RevokeClientToken(ctx, at.Token, "web", secret)
```
Without PKCE: `GenerateAuthorizationCode` and `ExchangeCodeForToken`. `Public: true` clients must use PKCE. Clients live in memory: register at every startup. Check `SubjectType` before treating `UserID` as a user. These are not login tokens: `stputil.IsLogin` rejects them.

For ready-made endpoints (authorize, token, consent) use `oauth2.NewOAuth2ServerProcessor` in `core/oauth2`; it needs a `DataLoader` **and** the same clients registered on `srv`. Read `processor.go` first.

## SSO (`plugins/sso`)

One server, many client apps. `Processor.Dispatch(rc)` returns `(handled, body, err)`; `rc` = `saxxx.NewXxxContext(…)`. Write `body` as bare JSON (no envelope: the client parses `loginId` at the top level), status 200, errors via `httpx.Deny`.

```go
// server: serves /sso/auth /sso/checkTicket /sso/signout /sso/doLogin
tpl := server.NewTemplate(mgr, &server.Config{TicketTimeout: 300, MaxRegClient: -1, SecretKey: secret,
	AllowURL: "https://app.example.com/*", Clients: map[string]*server.ClientCfg{"app": {ClientID: "app"}}})
proc := server.NewProcessor(tpl).SetCredentialChecker(users) // CheckCredential(name, password) (loginID, ok); only for /sso/doLogin

// client: serves /sso/login /sso/logout /sso/logoutCall
ct := client.NewTemplate(&client.Config{ServerURL: "https://sso.example.com", ClientID: "app", SecretKey: secret})
ct.SetManager(mgr)
```
- `/sso/auth` answers `{"redirect": …}` or `{"need_login": true}`; your handler performs the redirect or shows login.
- `/sso/login` does **not** sign in locally. It returns `loginId`: then call `stputil.Login(loginID)` and set the token.
- Single logout needs the callback URL registered: handle the ticket with `ct.CheckTicket(ticket, "https://app.example.com/sso/logoutCall")` instead of `/sso/login`.
- `checkTicket` and `signout` require `SecretKey` and are POST only.

## Account systems

```go
admin, err := core.NewBuilder().Storage(store).KeyPrefix("admin").LoginType("admin").Build()
stputil.Register("admin", admin)

tk, err := stputil.Type("admin").Login("1")
p := sagin.NewPlugin(admin) // middleware for admin routes
```
Methods on `Type(…)` and `WithContext(…)` take `loginID` as **string** only. Package functions such as `stputil.Login` use the `SetManager` one.

## Errors → HTTP

```go
if err != nil {
	d := httpx.Deny(err) // github.com/sa-tokens/sa-token-go/core/httpx; safe for clients
	c.JSON(d.Status, gin.H{"code": d.Code, "message": d.Message})
	return
}
```
401 not logged in / kicked / replaced / idle · 403 permission, role, banned · 500 storage.
Match causes with `errors.Is(err, core.ErrKickedOut)` etc.

## Before finishing

- `go build ./...` passes; call login, one protected route with and without token, and logout.
- Login handler verifies the password before `Login`; sa-token does not.
- No `stputil` wrappers, no duplicate login checks, no secrets in code.
