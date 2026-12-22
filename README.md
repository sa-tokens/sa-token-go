# Sa-Token-Go

**English** | **[中文](README_zh.md)**

[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.26-blue)](https://go.dev/doc/go1.26)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](https://opensource.org/licenses/Apache-2.0)
[![Version](https://img.shields.io/badge/version-v0.3.0-orange)](https://github.com/sa-tokens/sa-token-go/releases)

A lightweight, high-performance Go authentication and authorization framework, inspired by [sa-token](https://github.com/dromara/sa-token).

## 🆕 What's New in v0.3.0

> **Minimum Go version raised to 1.26.**

| Area | Change |
|------|--------|
| **Builder** | `Build()` now returns `(*Manager, error)` — no more silent panics at startup |
| **Refresh Token** | Rotation with reuse-grace window; new `RefreshTokenTimeout`, `RefreshAccessTimeout`, `RefreshReuseGrace` config fields; `EventRefresh` event |
| **Search** | Bounded memory window (`ErrSearchWindow`); streaming scan instead of full-key load |
| **Security** | Atomic token rotation; idle-timeout enforced on refresh; `RevokeRefreshToken` also revokes the linked access token |
| **Storage** | `adapter.Storage` v2 with `context` and atomic operations; wrap v0.2 custom drivers with `adapter.FromLegacy` |
| **Validation** | LoginID, device, service validated before key composition; wildcards (`*`, `?`, `[`) rejected |

[→ Full migration guide from v0.2.x](docs/migration/v0.3.md)

---

## 🤖 For AI Agents

Give your coding agent [skills/sa-token-go/SKILL.md](skills/sa-token-go/SKILL.md): it detects your framework and storage, asks how to configure sa-token, and writes the integration with the right calls.

For Claude Code, copy it into your project:

```bash
mkdir -p .claude/skills/sa-token-go
curl -fsSL https://raw.githubusercontent.com/sa-tokens/sa-token-go/main/skills/sa-token-go/SKILL.md -o .claude/skills/sa-token-go/SKILL.md
```

Other agents: attach the file or link to it in your prompt.

## ✨ Core Features

- 🔐 **Authentication** — Multi-device login, Token management
- 🛡️ **Authorization** — Fine-grained permission control, wildcard support (`*`, `user:*`, `user:*:view`)
- 🛣️ **Path-Based Auth** — Flexible path-based authentication with Ant-style wildcards
- 👥 **Role Management** — Flexible role authorization mechanism
- 🚫 **Account Ban** — Temporary/permanent account disabling with level support
- 👢 **Kickout** — Force user logout, multi-device mutual exclusion
- 💾 **Session Management** — Complete Session management
- ⏰ **Active Detection** — Automatic token activity detection and idle-timeout enforcement
- 🔄 **Auto Renewal** — Asynchronous token auto-renewal (400% performance improvement)
- 🎨 **Annotation Support** — `@SaCheckLogin`, `@SaCheckRole`, `@SaCheckPermission`, plus permission-set × role-set AND/OR
- 🎧 **Event System** — Powerful event system with priority and async execution
- 📦 **Modular Design** — Import only what you need, minimal dependencies
- 🔒 **Nonce Anti-Replay** — Prevent replay attacks with one-time tokens
- 🔄 **Refresh Token** — Rotation-based refresh token with reuse-grace and idle-timeout enforcement
- 🔐 **OAuth2** — Complete OAuth2 authorization code flow implementation

## 🚀 Quick Start

### 📥 Installation

#### Option 1: Simplified Import (Recommended) ✨

**Import only one framework integration package, which automatically includes core and stputil!**

```bash
# Import only the framework integration (includes core + stputil automatically)
go get github.com/sa-tokens/sa-token-go/integrations/gin@latest    # Gin framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/echo@latest   # Echo framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/fiber@latest  # Fiber v2 framework
go get github.com/sa-tokens/sa-token-go/integrations/fiberv3@latest # Fiber v3 framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/chi@latest    # Chi framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/gf@latest     # GoFrame framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/kratos@latest # Kratos framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/hertz@latest  # Hertz framework
# or
go get github.com/sa-tokens/sa-token-go/integrations/iris@latest   # Iris framework

# Storage module (choose one)
go get github.com/sa-tokens/sa-token-go/storage/memory@latest # Memory storage (dev)
go get github.com/sa-tokens/sa-token-go/storage/redis@latest  # Redis storage (prod)
```

#### Option 2: Separate Import

```bash
# Core modules
go get github.com/sa-tokens/sa-token-go/core@latest
go get github.com/sa-tokens/sa-token-go/stputil@latest

# Storage module (choose one)
go get github.com/sa-tokens/sa-token-go/storage/memory@latest # Memory storage (dev)
go get github.com/sa-tokens/sa-token-go/storage/redis@latest  # Redis storage (prod)

# Framework integration (optional)
go get github.com/sa-tokens/sa-token-go/integrations/gin@latest    # Gin framework
go get github.com/sa-tokens/sa-token-go/integrations/echo@latest   # Echo framework
go get github.com/sa-tokens/sa-token-go/integrations/fiber@latest  # Fiber v2 framework
go get github.com/sa-tokens/sa-token-go/integrations/fiberv3@latest # Fiber v3 framework
go get github.com/sa-tokens/sa-token-go/integrations/chi@latest    # Chi framework
go get github.com/sa-tokens/sa-token-go/integrations/gf@latest     # GoFrame framework
go get github.com/sa-tokens/sa-token-go/integrations/kratos@latest # Kratos framework
go get github.com/sa-tokens/sa-token-go/integrations/hertz@latest  # Hertz framework
go get github.com/sa-tokens/sa-token-go/integrations/iris@latest   # Iris framework
```

### ⚡ Minimal Usage

```go
package main

import (
    "log"

    "github.com/sa-tokens/sa-token-go/core"
    "github.com/sa-tokens/sa-token-go/stputil"
    "github.com/sa-tokens/sa-token-go/storage/memory"
)

func init() {
    // Build() returns (*Manager, error) — handle the error at startup
    mgr, err := core.NewBuilder().
        Storage(memory.NewStorage()).
        TokenName("Authorization").
        Timeout(86400).                      // 24 hours
        TokenStyle(core.TokenStyleRandom64). // Token style
        IsPrintBanner(true).                 // Show startup banner
        Build()
    if err != nil {
        log.Fatalf("sa-token: %v", err)
    }
    stputil.SetManager(mgr)
}
```

**Startup banner:**

```
   _____         ______      __                  ______
  / ___/____ _  /_  __/___  / /_____  ____      / ____/____
  \__ \/ __  |   / / / __ \/ //_/ _ \/ __ \_____/ / __/ __ \
 ___/ / /_/ /   / / / /_/ / ,< /  __/ / / /_____/ /_/ / /_/ /
/____/\__,_/   /_/  \____/_/|_|\___/_/ /_/      \____/\____/

:: Sa-Token-Go ::                                    (v0.3.0)
:: Go Version ::                                     go1.26.0
:: GOOS/GOARCH ::                                    linux/amd64

┌─────────────────────────────────────────────────────────┐
│ Token Style     : random64                              │
│ Token Timeout   : 86400                      seconds    │
│ Auto Renew      : true                                  │
└─────────────────────────────────────────────────────────┘
```

```go
func main() {
    token, _ := stputil.Login(1000)
    println("Login successful, Token:", token)

    stputil.SetPermissions(1000, []string{"user:read", "user:write"})

    if stputil.HasPermission(1000, "user:read") {
        println("Has permission!")
    }

    stputil.Logout(1000)
}
```

## 🔧 Core API

### 🔑 Authentication

```go
// Login
token, _ := stputil.Login(1000)
token, _ := stputil.Login("user123")
token, _ := stputil.Login(1000, "mobile")  // Specify device

// Check login status
isLogin := stputil.IsLogin(token)

// Get login ID
loginID, _ := stputil.GetLoginID(token)

// Logout
stputil.Logout(1000)
stputil.LogoutByToken(token)

// Kickout
stputil.Kickout(1000)
stputil.Kickout(1000, "mobile")
```

### 🛡️ Permission Management

```go
// Set permissions
stputil.SetPermissions(1000, []string{
    "user:read",
    "user:write",
    "admin:*",  // Wildcard: matches all admin permissions
})

// Check single permission
hasPermission := stputil.HasPermission(1000, "user:read")
hasPermission  = stputil.HasPermission(1000, "admin:delete")  // Wildcard match

// Check multiple permissions
hasAll := stputil.HasPermissionsAnd(1000, []string{"user:read", "user:write"})  // AND
hasAny := stputil.HasPermissionsOr(1000, []string{"admin", "super"})            // OR
```

### 👥 Role Management

```go
// Set roles
stputil.SetRoles(1000, []string{"admin", "manager"})

// Check role
hasRole := stputil.HasRole(1000, "admin")

// Check multiple roles
hasAll := stputil.HasRolesAnd(1000, []string{"admin", "manager"})
hasAny := stputil.HasRolesOr(1000, []string{"admin", "super"})
```

### 💾 Session Management

```go
// Get session
sess, _ := stputil.GetSession(1000)

// Set data
sess.Set(ctx, "nickname", "John")
sess.Set(ctx, "age", 25)

// Get data
nickname := sess.GetString("nickname")
age := sess.GetInt("age")

// Delete data
sess.Delete(ctx, "nickname")

// Delete session
stputil.DeleteSession(1000)
```

### 🚫 Account Management

```go
// Disable for 1 hour
stputil.Disable(1000, 1*time.Hour)

// Permanent disable
stputil.Disable(1000, 0)

// Enable account
stputil.Untie(1000)

// Check if disabled
isDisabled := stputil.IsDisable(1000)

// Get remaining disable time
remainingTime, _ := stputil.GetDisableTime(1000)
```

### 🧩 Advanced Usage

#### Context Identity (Switch + Token-in-Context)

```go
ctx := context.Background()
ctx = stputil.SetTokenValueToCtx(ctx, token)

// Resolve loginID from token in context
loginID, err := stputil.GetLoginIDFromCtx(ctx)

// Switch identity for current call chain
ctx = stputil.SwitchTo(ctx, "admin-1001")
switchedID, _ := stputil.GetLoginIDFromCtx(ctx) // -> admin-1001
```

#### Safe Auth + Tiered Disable

```go
// Open second-level auth for 5 minutes
_ = stputil.OpenSafe(token, "pay", 300)
_ = stputil.CheckSafe(token, "pay")

// Tiered disable: service=comment, level=2
_ = stputil.DisableLevel(1000, "comment", 2, time.Hour)
_ = stputil.CheckDisableLevel(1000, "comment", 1) // blocked when level >= 1
```

#### Kickout + Terminal Query

```go
// Replace current device token(s) according to ReplacedRange
_ = stputil.Replaced(1000, "mobile")

// Query active terminals and trusted device flags
terminals, _ := stputil.GetTerminalListByLoginID(1000)
isTrusted    := stputil.IsTrustDeviceID(1000, "ios-device-id")
_             = stputil.AddTrustDeviceID(1000, "ios-device-id")

// Search tokens/sessions (bounded window, max 10 000 results)
tokens, _ := stputil.SearchTokenValue("abc", 0, 20, true)
```

## 🌐 Framework Integration

### Unified Token Extraction

All integrations implement a consistent token-reading order:

1. **Header** — `Authorization: Bearer <token>` or the custom token name; falls back to the `Authorization` header when a custom name is used
2. **Cookie** — the configured token name
3. **Query** — `?<tokenName>=<value>` (API-key style)

`TokenPrefix` (e.g. `"Bearer "`) is stripped from every path. `IsReadHeader` / `IsReadCookie` control which layers are active.

### 🌟 Gin Integration

```go
import (
    "github.com/gin-gonic/gin"
    sagin "github.com/sa-tokens/sa-token-go/integrations/gin"
    "github.com/sa-tokens/sa-token-go/storage/memory"
)

func main() {
    mgr, err := sagin.NewBuilder().
        Storage(memory.NewStorage()).
        Build()
    if err != nil {
        log.Fatal(err)
    }
    sagin.SetManager(mgr)
    plugin := sagin.NewPlugin(mgr)

    r := gin.Default()

    r.POST("/login", func(c *gin.Context) {
        token, _ := sagin.Login(c.PostForm("user_id"))
        c.JSON(200, gin.H{"token": token})
    })

    // Annotation-style decorators
    r.GET("/public",    sagin.Ignore(),                  publicHandler)
    r.GET("/user",      sagin.CheckLogin(),              userHandler)
    r.GET("/admin",     sagin.CheckPermission("admin:*"), adminHandler)
    r.GET("/manager",   sagin.CheckRole("manager"),       managerHandler)
    r.GET("/sensitive", sagin.CheckDisable(),             sensitiveHandler)

    // Recommended middleware order for protected routes
    api := r.Group("/api")
    api.Use(plugin.TokenInterceptor(), plugin.AuthMiddleware())
    api.GET("/token", func(c *gin.Context) {
        c.JSON(200, gin.H{"token": sagin.GetTokenFromCtx(c)})
    })

    r.Run(":8080")
}
```

### 🎯 Annotation Decorators

| Decorator | Description | Example |
|-----------|-------------|---------|
| `@SaIgnore` | Ignore authentication | `sagin.Ignore()` |
| `@SaCheckLogin` | Require login | `sagin.CheckLogin()` |
| `@SaCheckRole` | Require role (OR within list) | `sagin.CheckRole("admin")` |
| `@SaCheckPermission` | Require permission (OR within list) | `sagin.CheckPermission("admin:*")` |
| `@SaCheckDisable` | Check if account is disabled | `sagin.CheckDisable()` |
| Permission × Role AND | Both permission-set and role-set must pass | `sagin.CheckPermissionRoleAnd(perms, roles)` |
| Permission × Role OR | Either permission-set or role-set may pass | `sagin.CheckPermissionRoleOr(perms, roles)` |

### 🔌 Other Framework Integrations

**Echo / Fiber / Fiber v3 / Chi / Kratos / Hertz / Iris** support the same annotation decorators:

```go
// Echo
import saecho "github.com/sa-tokens/sa-token-go/integrations/echo"
e.GET("/user", saecho.CheckLogin(), handler)

// Fiber (v2)
import safiber "github.com/sa-tokens/sa-token-go/integrations/fiber"
app.Get("/user", safiber.CheckLogin(), handler)

// Fiber v3
import safiberv3 "github.com/sa-tokens/sa-token-go/integrations/fiberv3"
app.Get("/user", safiberv3.CheckLogin(), handler)

// Chi
import sachi "github.com/sa-tokens/sa-token-go/integrations/chi"
r.Get("/user", sachi.CheckLogin(), handler)

// Hertz
import sahertz "github.com/sa-tokens/sa-token-go/integrations/hertz"
h.GET("/user", sahertz.CheckLogin(), handler)

// Iris
import sairis "github.com/sa-tokens/sa-token-go/integrations/iris"
app.Get("/user", sairis.CheckLogin(), handler)
```

## 🎨 Advanced Features

### 🎨 Token Styles

Sa-Token-Go supports 9 token generation styles:

| Style | Format Example | Length | Use Case |
|-------|---------------|--------|----------|
| **UUID** | `550e8400-e29b-41d4-...` | 36 | General purpose |
| **Simple** | `aB3dE5fG7hI9jK1l` | 16 | Compact tokens |
| **Random32/64/128** | Random string | 32/64/128 | High security |
| **JWT** | `eyJhbGciOiJIUzI1...` | Variable | Stateless auth |
| **Hash** | `a3f5d8b2c1e4f6a9...` | 64 | SHA256 hash |
| **Timestamp** | `1700000000123_user1000_...` | Variable | Time traceable |
| **Tik** | `7Kx9mN2pQr4` | 11 | Short ID (like TikTok) |

```go
mgr, _ := core.NewBuilder().
    Storage(memory.NewStorage()).
    TokenStyle(core.TokenStyleJWT).
    JwtSecretKey("your-256-bit-secret").
    Timeout(3600).
    Build()
```

[👉 View Token Style Examples](examples/token-styles/)

### 🔒 Security Features

#### 🔐 Nonce Anti-Replay Attack

```go
nonce, _ := stputil.GenerateNonce()

valid := stputil.VerifyNonce(nonce)  // true
valid  = stputil.VerifyNonce(nonce)  // false (prevents replay)
```

#### 🔄 Refresh Token Mechanism (v0.3.0)

Access tokens issued by `LoginWithRefreshToken` are **short-lived (default 2 h) and non-renewing**; the refresh token alone extends the sign-in.

```go
// Login — get an access token + refresh token pair
info, _ := stputil.LoginWithRefreshToken(1000, "web")
fmt.Println("Access Token:",  info.AccessToken)
fmt.Println("Refresh Token:", info.RefreshToken)
// Access token expires in RefreshAccessTimeout (default 2 h)

// Exchange the refresh token for a new pair
// Rotation: the old refresh token is consumed; a reuse-grace window
// makes concurrent retries safe.
newInfo, _ := stputil.RefreshAccessToken(info.RefreshToken)

// Revoke a refresh token (and its linked access token)
_ = stputil.RevokeRefreshToken(info.RefreshToken)
```

**Configuration:**

```go
mgr, _ := core.NewBuilder().
    Storage(memory.NewStorage()).
    RefreshTokenTimeout(30 * 24 * 3600).  // Refresh token lifetime: 30 days
    RefreshAccessTimeout(2 * 3600).        // Access token lifetime: 2 hours
    RefreshReuseGrace(10).                 // Grace window for concurrent retries: 10 s
    Build()
```

#### 🔑 OAuth2 Authorization Code Flow

```go
oauth2Server := stputil.GetOAuth2Server()

oauth2Server.RegisterClient(&core.OAuth2Client{
    ClientID:     "webapp",
    ClientSecret: "secret123",
    RedirectURIs: []string{"http://localhost:8080/callback"},
    GrantTypes:   []core.OAuth2GrantType{core.GrantTypeAuthorizationCode},
    Scopes:       []string{"read", "write"},
})

authCode, _ := oauth2Server.GenerateAuthorizationCode(
    ctx, "webapp", "http://localhost:8080/callback", "user123", []string{"read"},
)

accessToken, _ := oauth2Server.ExchangeCodeForToken(
    ctx, authCode.Code, "webapp", "secret123", "http://localhost:8080/callback",
)
```

[👉 View Complete OAuth2 Example](examples/oauth2-example/)

### 🎧 Event System

```go
mgr, _ := core.NewBuilder().Storage(storage).Build()

// Listen to login events
mgr.RegisterFunc(core.EventLogin, func(data *core.EventData) {
    fmt.Printf("[LOGIN] User: %s, Token: %s\n", data.LoginID, data.Token)
})

// Listen to logout events
mgr.RegisterFunc(core.EventLogout, func(data *core.EventData) {
    fmt.Printf("[LOGOUT] User: %s\n", data.LoginID)
})

// Advanced: priority and sync execution
mgr.RegisterWithConfig(core.EventLogin,
    core.ListenerFunc(auditLogger),
    core.ListenerConfig{Priority: 100, Async: false},
)

// Wildcard — all events
mgr.RegisterFunc(core.EventAll, func(data *core.EventData) {
    log.Printf("[%s] %s", data.Event, data.LoginID)
})

stputil.SetManager(mgr)
```

**Available events:**

| Event | When |
|-------|------|
| `EventLogin` | User logs in |
| `EventLogout` | User logs out |
| `EventKickout` | Force logout |
| `EventReplaced` | Session displaced by a new login |
| `EventDisable` | Account banned |
| `EventRefresh` | Refresh token exchanged for new access token (v0.3.0) |
| `EventPermissionCheck` | Permission check |
| `EventRoleCheck` | Role check |
| `EventAll` | All events (wildcard) |

`EventReplaced` and `EventRefresh` are exported by `core/listener` (`listener.EventRefresh`).

[→ View Event System Documentation](docs/guide/listener.md)

## 📦 Project Structure

```
sa-token-go/
├── core/                    # Core module
│   ├── adapter/            # Storage adapter interfaces (v2)
│   ├── builder/            # Builder pattern
│   ├── config/             # Configuration
│   ├── context/            # Context helpers
│   ├── listener/           # Event listener
│   ├── manager/            # Authentication manager
│   ├── oauth2/             # OAuth2 implementation
│   ├── security/           # Security features (Nonce, RefreshToken)
│   ├── session/            # Session management
│   ├── store/              # Store facade (Scan, Keys)
│   ├── token/              # Token generator
│   └── utils/              # Utility functions
│
├── stputil/                # Global utility
│
├── storage/                # Storage modules
│   ├── memory/             # Memory storage
│   └── redis/              # Redis storage
│
├── integrations/           # Framework integrations
│   ├── gin/                # Gin (annotations; permission×role AND/OR)
│   ├── echo/               # Echo
│   ├── fiber/              # Fiber v2
│   ├── fiberv3/            # Fiber v3
│   ├── chi/                # Chi
│   ├── gf/                 # GoFrame
│   ├── kratos/             # Kratos
│   ├── hertz/              # Hertz
│   └── iris/               # Iris
│
├── examples/               # Example projects
│   ├── quick-start/        # Quick start
│   ├── token-styles/       # Token style demos
│   ├── security-features/  # Security features demos
│   ├── oauth2-example/     # Complete OAuth2 example
│   ├── annotation/         # Annotation usage
│   ├── jwt-example/        # JWT example
│   ├── redis-example/      # Redis example
│   ├── listener-example/   # Event listener example
│   └── gin/echo/fiber/...  # Framework integration examples
│
└── docs/                   # Documentation
    ├── tutorial/           # Tutorials
    ├── guide/              # Usage guides
    ├── api/                # API documentation
    ├── design/             # Design documents
    └── migration/          # Migration guides
```

## 📚 Documentation & Examples

### 📖 Documentation

- [Quick Start](docs/tutorial/quick-start.md) — Get started in 5 minutes
- [Authentication](docs/guide/authentication.md) — Authentication guide
- [Path-Based Auth](docs/guide/path-auth.md) — Path-based authentication guide
- [Permission](docs/guide/permission.md) — Permission system
- [Annotations](docs/guide/annotation.md) — Decorator pattern guide
- [Event Listener](docs/guide/listener.md) — Event system guide
- [JWT Integration](docs/guide/jwt.md) — JWT token guide
- [Redis Storage](docs/guide/redis-storage.md) — Redis storage configuration
- [Nonce Anti-Replay](docs/guide/nonce.md) — Nonce anti-replay attack
- [Refresh Token](docs/guide/refresh-token.md) — Refresh token mechanism
- [OAuth2](docs/guide/oauth2.md) — OAuth2 authorization guide
- [Migration: v0.2.x → v0.3.0](docs/migration/v0.3.md) — Upgrade guide

### 📋 API Reference

- [StpUtil API](docs/api/stputil.md) — Complete global utility API reference

### 💡 Example Projects

| Example | Description | Path |
|---------|-------------|------|
| ⚡ Quick Start | Builder + StpUtil minimal usage | [examples/quick-start/](examples/quick-start/) |
| 🎨 Token Styles | 9 token style demonstrations | [examples/token-styles/](examples/token-styles/) |
| 🔒 Security Features | Nonce / RefreshToken / OAuth2 | [examples/security-features/](examples/security-features/) |
| 🔐 OAuth2 Example | Complete OAuth2 implementation | [examples/oauth2-example/](examples/oauth2-example/) |
| 📝 Annotations | Annotation usage example | [examples/annotation/](examples/annotation/) |
| 🔑 JWT Example | JWT token usage | [examples/jwt-example/](examples/jwt-example/) |
| 💾 Redis Example | Redis storage example | [examples/redis-example/](examples/redis-example/) |
| 🎧 Event Listener | Event system usage | [examples/listener-example/](examples/listener-example/) |
| 🌐 Gin (Simple) | Minimal Gin integration | [examples/gin/gin-simple/](examples/gin/gin-simple/) |
| 🌐 Gin (Full) | Config-driven Gin integration | [examples/gin/gin-example/](examples/gin/gin-example/) |
| 🌐 Echo | Echo framework integration | [examples/echo/echo-example/](examples/echo/echo-example/) |
| 🌐 Fiber | Fiber v2 framework integration | [examples/fiber/fiber-example/](examples/fiber/fiber-example/) |
| 🌐 Fiber v3 | Fiber v3 framework integration | [examples/fiberv3/fiberv3-example/](examples/fiberv3/fiberv3-example/) |
| 🌐 Chi | Chi framework integration | [examples/chi/chi-example/](examples/chi/chi-example/) |
| 🌐 GoFrame | GoFrame framework integration | [examples/gf/](examples/gf/) |
| 🌐 Kratos | Kratos framework integration | [examples/kratos/kratos-example/](examples/kratos/kratos-example/) |
| 🌐 Hertz | Hertz framework integration | [examples/hertz/hertz-example/](examples/hertz/hertz-example/) |
| 🌐 Iris | Iris framework integration | [examples/iris/iris-example/](examples/iris/iris-example/) |

### 💾 Storage Options

- [Memory Storage](storage/memory/) — For development environment
- [Redis Storage](storage/redis/) — For production environment

## 📄 License

This project is licensed under the Apache License 2.0 — see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Inspired by [sa-token](https://github.com/dromara/sa-token) — A powerful Java authentication framework
- Built with ❤️ using Go

### Contributors

Special thanks to all contributors:

- [@qprodn](https://github.com/qprodn)
- [@Zany2](https://github.com/Zany2)
- [@zyw](https://github.com/zyw)
- [@nuanxinqing123](https://github.com/nuanxinqing123)
- [@vera-byte](https://github.com/vera-byte)
- [@MoLing-Dong](https://github.com/MoLing-Dong)

## 📞 Support

- 💬 Issues: [GitHub Issues](https://github.com/sa-tokens/sa-token-go/issues)
- 📖 Documentation: [docs/](docs/)
