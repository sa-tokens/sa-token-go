# Sa-Token-Go

**中文文档** | **[English](README.md)**

[![Go Version](https://img.shields.io/badge/Go-%3E%3D1.26-blue)](https://go.dev/doc/go1.26)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](https://opensource.org/licenses/Apache-2.0)
[![Version](https://img.shields.io/badge/version-v0.3.0-orange)](https://github.com/sa-tokens/sa-token-go/releases)

一个轻量级、高性能的 Go 权限认证框架，参考 [sa-token](https://github.com/dromara/sa-token) 设计。

## 💬 微信交流群

<img src="https://res.dev33.cn/contact/sa-token-go--wx-group-qr.png?date=2026-12-17" alt="sa-token-go 微信交流群" width="200px" height="300px" />

---

## 🆕 v0.3.0 更新亮点

> **最低 Go 版本提升至 1.26。**

| 方向 | 变更 |
|------|------|
| **Builder** | `Build()` 现在返回 `(*Manager, error)`，启动时不再静默 panic |
| **刷新令牌** | 轮换 + 宽限期窗口；新增 `RefreshTokenTimeout`、`RefreshAccessTimeout`、`RefreshReuseGrace` 配置；新增 `EventRefresh` 事件 |
| **搜索** | 有界内存窗口（`ErrSearchWindow`）；流式扫描，不再全量加载键 |
| **安全** | 令牌原子轮换；刷新时校验闲置超时；`RevokeRefreshToken` 同时撤销关联的访问令牌 |
| **存储** | `adapter.Storage` v2：支持 `context` 和原子操作；v0.2 的自定义驱动用 `adapter.FromLegacy` 包装 |
| **校验** | LoginID、device、service 在拼键前校验；拒绝通配符（`*`、`?`、`[`） |

[→ 完整升级指南（v0.2.x → v0.3.0）](docs/migration/v0.3_zh.md)

---



## 🤖 给 AI Agent 使用

把 [skills/sa-token-go/SKILL.md](skills/sa-token-go/SKILL.md) 交给你的编码 Agent：它会识别项目的 Web 框架和存储，询问 sa-token 的配置选项，再按正确的调用方式完成接入。

Claude Code 可直接复制到项目中：

```bash
mkdir -p .claude/skills/sa-token-go
curl -fsSL https://raw.githubusercontent.com/sa-tokens/sa-token-go/main/skills/sa-token-go/SKILL.md -o .claude/skills/sa-token-go/SKILL.md
```

其他 Agent：在提示词中附上该文件或它的链接。

## ✨ 核心特性

- 🔐 **登录认证** — 支持多设备登录、Token 管理
- 🛡️ **权限验证** — 细粒度权限控制、通配符支持（`*`、`user:*`、`user:*:view`）
- 🛣️ **路径鉴权** — 灵活的路径鉴权、支持 Ant 风格通配符
- 👥 **角色管理** — 灵活的角色授权机制
- 🚫 **账号封禁** — 临时/永久封禁、分级封禁
- 👢 **踢人下线** — 强制用户下线、多端互斥登录
- 💾 **Session 会话** — 完整的 Session 管理
- ⏰ **活跃检测** — 自动检测 Token 活跃度、闲置超时强制执行
- 🔄 **自动续期** — Token 异步自动续期（性能提升 400%）
- 🎨 **注解支持** — `@SaCheckLogin`、`@SaCheckRole`、`@SaCheckPermission`，以及权限组×角色组 AND/OR
- 🎧 **事件监听** — 强大的事件系统、支持优先级、异步执行
- 📦 **模块化设计** — 按需导入、最小依赖
- 🔒 **Nonce 防重放** — 防止请求重放攻击、一次性令牌
- 🔄 **Refresh Token** — 轮换式刷新令牌、宽限期重试、闲置超时强制执行
- 🔐 **OAuth2** — 完整的 OAuth2 授权码模式实现

## 🚀 快速开始

### 📥 安装

#### 方式一：简化导入（推荐）✨

**只需导入一个框架集成包，自动包含 core 和 stputil 功能！**

```bash
go get github.com/sa-tokens/sa-token-go/integrations/gin@latest    # Gin 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/echo@latest   # Echo 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/fiber@latest  # Fiber v2 框架
go get github.com/sa-tokens/sa-token-go/integrations/fiberv3@latest # Fiber v3 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/chi@latest    # Chi 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/gf@latest     # GoFrame 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/kratos@latest # Kratos 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/hertz@latest  # Hertz 框架
# 或
go get github.com/sa-tokens/sa-token-go/integrations/iris@latest   # Iris 框架

# 存储模块（选一个）
go get github.com/sa-tokens/sa-token-go/storage/memory@latest # 内存存储（开发）
go get github.com/sa-tokens/sa-token-go/storage/redis@latest  # Redis 存储（生产）
```

#### 方式二：分开导入

```bash
# 核心模块
go get github.com/sa-tokens/sa-token-go/core@latest
go get github.com/sa-tokens/sa-token-go/stputil@latest

# 存储模块（选一个）
go get github.com/sa-tokens/sa-token-go/storage/memory@latest
go get github.com/sa-tokens/sa-token-go/storage/redis@latest

# 框架集成（可选）
go get github.com/sa-tokens/sa-token-go/integrations/gin@latest
go get github.com/sa-tokens/sa-token-go/integrations/echo@latest
go get github.com/sa-tokens/sa-token-go/integrations/fiber@latest
go get github.com/sa-tokens/sa-token-go/integrations/fiberv3@latest
go get github.com/sa-tokens/sa-token-go/integrations/chi@latest
go get github.com/sa-tokens/sa-token-go/integrations/gf@latest
go get github.com/sa-tokens/sa-token-go/integrations/kratos@latest
go get github.com/sa-tokens/sa-token-go/integrations/hertz@latest
go get github.com/sa-tokens/sa-token-go/integrations/iris@latest
```

### ⚡ 超简洁使用

```go
package main

import (
    "log"

    "github.com/sa-tokens/sa-token-go/core"
    "github.com/sa-tokens/sa-token-go/stputil"
    "github.com/sa-tokens/sa-token-go/storage/memory"
)

func init() {
    // Build() 返回 (*Manager, error) — 在启动时处理错误
    mgr, err := core.NewBuilder().
        Storage(memory.NewStorage()).
        TokenName("Authorization").
        Timeout(86400).                      // 24 小时
        TokenStyle(core.TokenStyleRandom64). // Token 风格
        IsPrintBanner(true).                 // 显示启动 Banner
        Build()
    if err != nil {
        log.Fatalf("sa-token: %v", err)
    }
    stputil.SetManager(mgr)
}
```

**启动时显示的 Banner：**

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
    println("登录成功，Token:", token)

    stputil.SetPermissions(1000, []string{"user:read", "user:write"})

    if stputil.HasPermission(1000, "user:read") {
        println("有权限！")
    }

    stputil.Logout(1000)
}
```

## 🔧 核心 API

### 🔑 登录认证

```go
// 登录（支持 int, int64, uint, string）
token, _ := stputil.Login(1000)
token, _ := stputil.Login("user123")
token, _ := stputil.Login(1000, "mobile")  // 指定设备

// 检查登录（自动异步续签）
isLogin := stputil.IsLogin(token)

// 获取登录 ID
loginID, _ := stputil.GetLoginID(token)

// 登出
stputil.Logout(1000)
stputil.LogoutByToken(token)

// 踢人下线
stputil.Kickout(1000)
stputil.Kickout(1000, "mobile")
```

### 🛡️ 权限验证

```go
// 设置权限
stputil.SetPermissions(1000, []string{
    "user:read",
    "user:write",
    "admin:*",  // 通配符：匹配所有 admin 权限
})

// 检查权限
hasPermission := stputil.HasPermission(1000, "user:read")
hasPermission  = stputil.HasPermission(1000, "admin:delete")  // 通配符匹配

// 多权限检查
hasAll := stputil.HasPermissionsAnd(1000, []string{"user:read", "user:write"})  // AND
hasAny := stputil.HasPermissionsOr(1000, []string{"admin", "super"})            // OR
```

### 👥 角色管理

```go
stputil.SetRoles(1000, []string{"admin", "manager"})

hasRole := stputil.HasRole(1000, "admin")

hasAll := stputil.HasRolesAnd(1000, []string{"admin", "manager"})
hasAny := stputil.HasRolesOr(1000, []string{"admin", "super"})
```

### 💾 Session 管理

```go
sess, _ := stputil.GetSession(1000)

sess.Set(ctx, "nickname", "张三")
sess.Set(ctx, "age", 25)

nickname := sess.GetString("nickname")
age := sess.GetInt("age")

sess.Delete(ctx, "nickname")
stputil.DeleteSession(1000)
```

### 🚫 账号封禁

```go
// 封禁 1 小时
stputil.Disable(1000, 1*time.Hour)

// 永久封禁
stputil.Disable(1000, 0)

// 解封
stputil.Untie(1000)

isDisabled := stputil.IsDisable(1000)

remainingTime, _ := stputil.GetDisableTime(1000)
```

### 🧩 进阶用法

#### 上下文身份链路（Switch + Context Token）

```go
ctx := context.Background()
ctx = stputil.SetTokenValueToCtx(ctx, token)

loginID, err := stputil.GetLoginIDFromCtx(ctx)

// 临时切换身份（优先级高于 Token 解析）
ctx = stputil.SwitchTo(ctx, "admin-1001")
switchedID, _ := stputil.GetLoginIDFromCtx(ctx) // -> admin-1001
```

#### 二级认证 + 分级封禁

```go
// 开启二级认证（5 分钟）
_ = stputil.OpenSafe(token, "pay", 300)
_ = stputil.CheckSafe(token, "pay")

// 分级封禁：service=comment，level=2
_ = stputil.DisableLevel(1000, "comment", 2, time.Hour)
_ = stputil.CheckDisableLevel(1000, "comment", 1) // level>=1 即拦截
```

#### 顶号下线 + 终端与检索

```go
_ = stputil.Replaced(1000, "mobile")

terminals, _ := stputil.GetTerminalListByLoginID(1000)
isTrusted    := stputil.IsTrustDeviceID(1000, "ios-device-id")
_             = stputil.AddTrustDeviceID(1000, "ios-device-id")

// 检索 token/session（有界窗口，最多 10 000 条）
tokens, _ := stputil.SearchTokenValue("abc", 0, 20, true)
```

## 🌐 框架集成

### 统一 Token 提取

所有集成按统一顺序读取 Token：

1. **Header** — `Authorization: Bearer <token>` 或自定义 TokenName；自定义 TokenName 时回退到 `Authorization` Bearer
2. **Cookie** — 配置的 TokenName
3. **Query** — `?<tokenName>=<value>`（API key 场景）

每路取值均经 `TokenPrefix` 剥离处理。`IsReadHeader` / `IsReadCookie` 控制各层是否开启。

### 🌟 Gin 集成（单一导入）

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

    // 注解装饰器
    r.GET("/public",    sagin.Ignore(),                  publicHandler)
    r.GET("/user",      sagin.CheckLogin(),              userHandler)
    r.GET("/admin",     sagin.CheckPermission("admin:*"), adminHandler)
    r.GET("/manager",   sagin.CheckRole("manager"),       managerHandler)
    r.GET("/sensitive", sagin.CheckDisable(),             sensitiveHandler)

    // 受保护路由推荐中间件顺序
    api := r.Group("/api")
    api.Use(plugin.TokenInterceptor(), plugin.AuthMiddleware())
    api.GET("/token", func(c *gin.Context) {
        c.JSON(200, gin.H{"token": sagin.GetTokenFromCtx(c)})
    })

    r.Run(":8080")
}
```

### 🎯 注解装饰器

| 注解 | 说明 | 示例 |
|------|------|------|
| `@SaIgnore` | 忽略认证 | `sagin.Ignore()` |
| `@SaCheckLogin` | 需要登录 | `sagin.CheckLogin()` |
| `@SaCheckRole` | 需要角色（组内 OR） | `sagin.CheckRole("admin")` |
| `@SaCheckPermission` | 需要权限（组内 OR） | `sagin.CheckPermission("admin:*")` |
| `@SaCheckDisable` | 检查封禁 | `sagin.CheckDisable()` |
| 权限组×角色组 AND | 权限组与角色组都必须通过 | `sagin.CheckPermissionRoleAnd(perms, roles)` |
| 权限组×角色组 OR | 权限组或角色组任一通过 | `sagin.CheckPermissionRoleOr(perms, roles)` |

### 🔌 其他框架集成

**Echo / Fiber / Fiber v3 / Chi / Kratos / Hertz / Iris** 同样支持注解装饰器：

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

## 🎨 高级特性

### 🎨 Token 风格

Sa-Token-Go 支持 9 种 Token 生成风格：

| 风格 | 格式示例 | 长度 | 适用场景 |
|------|----------|------|----------|
| **UUID** | `550e8400-e29b-41d4-...` | 36 | 通用场景 |
| **Simple** | `aB3dE5fG7hI9jK1l` | 16 | 紧凑型 Token |
| **Random32/64/128** | 随机字符串 | 32/64/128 | 高安全性 |
| **JWT** | `eyJhbGciOiJIUzI1...` | 可变 | 无状态认证 |
| **Hash** | `a3f5d8b2c1e4f6a9...` | 64 | SHA256 哈希 |
| **Timestamp** | `1700000000123_user1000_...` | 可变 | 可追溯时间 |
| **Tik** | `7Kx9mN2pQr4` | 11 | 短 ID（类似抖音） |

```go
mgr, _ := core.NewBuilder().
    Storage(memory.NewStorage()).
    TokenStyle(core.TokenStyleJWT).
    JwtSecretKey("your-256-bit-secret").
    Timeout(3600).
    Build()
```

[👉 查看 Token 风格示例](examples/token-styles/)

### 🔒 安全特性

#### 🔐 Nonce 防重放攻击

```go
nonce, _ := stputil.GenerateNonce()

valid := stputil.VerifyNonce(nonce)  // true
valid  = stputil.VerifyNonce(nonce)  // false（防止重放）
```

#### 🔄 Refresh Token 刷新机制（v0.3.0）

通过 `LoginWithRefreshToken` 签发的访问令牌**短命（默认 2 小时）且不续期**，登录只能靠刷新令牌延续。

```go
// 登录，获取访问令牌 + 刷新令牌
info, _ := stputil.LoginWithRefreshToken(1000, "web")
fmt.Println("访问令牌:", info.AccessToken)
fmt.Println("刷新令牌:", info.RefreshToken)
// 访问令牌在 RefreshAccessTimeout 后过期（默认 2 小时）

// 用刷新令牌换取新的一对令牌
// 轮换：旧刷新令牌消耗后，宽限期内的并发重试可安全重用。
newInfo, _ := stputil.RefreshAccessToken(info.RefreshToken)

// 撤销刷新令牌（同时撤销关联的访问令牌）
_ = stputil.RevokeRefreshToken(info.RefreshToken)
```

**配置示例：**

```go
mgr, _ := core.NewBuilder().
    Storage(memory.NewStorage()).
    RefreshTokenTimeout(30 * 24 * 3600).  // 刷新令牌有效期：30 天
    RefreshAccessTimeout(2 * 3600).        // 访问令牌有效期：2 小时
    RefreshReuseGrace(10).                 // 并发重试宽限窗口：10 秒
    Build()
```

#### 🔑 OAuth2 授权码模式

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

[👉 查看 OAuth2 完整示例](examples/oauth2-example/)

### 🎧 事件监听

```go
mgr, _ := core.NewBuilder().Storage(storage).Build()

// 监听登录事件
mgr.RegisterFunc(core.EventLogin, func(data *core.EventData) {
    fmt.Printf("[LOGIN] User: %s, Token: %s\n", data.LoginID, data.Token)
})

// 监听登出事件
mgr.RegisterFunc(core.EventLogout, func(data *core.EventData) {
    fmt.Printf("[LOGOUT] User: %s\n", data.LoginID)
})

// 高级特性：优先级、同步执行
mgr.RegisterWithConfig(core.EventLogin,
    core.ListenerFunc(auditLogger),
    core.ListenerConfig{Priority: 100, Async: false},
)

// 监听所有事件（通配符）
mgr.RegisterFunc(core.EventAll, func(data *core.EventData) {
    log.Printf("[%s] %s", data.Event, data.LoginID)
})

stputil.SetManager(mgr)
```

**可用事件：**

| 事件 | 触发时机 |
|------|----------|
| `EventLogin` | 用户登录 |
| `EventLogout` | 用户登出 |
| `EventKickout` | 强制下线 |
| `EventReplaced` | 被新登录顶下线 |
| `EventDisable` | 账号封禁 |
| `EventRefresh` | 刷新令牌换取新的访问令牌（v0.3.0） |
| `EventPermissionCheck` | 权限检查 |
| `EventRoleCheck` | 角色检查 |
| `EventAll` | 所有事件（通配符） |

`EventReplaced`、`EventRefresh` 由 `core/listener` 包导出（如 `listener.EventRefresh`）。

[→ 查看事件监听完整文档](docs/guide/listener_zh.md)

## 🏗️ 架构图

<img src="docs/IMG_3976.JPG" alt="sa-token-go 架构图" width="200px" height="300px" />

## 📦 项目结构

```
sa-token-go/
├── core/                    # 核心模块
│   ├── adapter/            # 存储适配器接口（v2）
│   ├── builder/            # Builder 构建器
│   ├── config/             # 配置
│   ├── context/            # 上下文工具
│   ├── listener/           # 事件监听
│   ├── manager/            # 认证管理器
│   ├── oauth2/             # OAuth2 实现
│   ├── security/           # 安全特性（Nonce、RefreshToken）
│   ├── session/            # Session 管理
│   ├── store/              # Store 门面（Scan、Keys）
│   ├── token/              # Token 生成器
│   └── utils/              # 工具函数
│
├── stputil/                # 全局工具类
│
├── storage/                # 存储模块
│   ├── memory/             # 内存存储
│   └── redis/              # Redis 存储
│
├── integrations/           # 框架集成
│   ├── gin/                # Gin（含注解；权限组×角色组 AND/OR）
│   ├── echo/               # Echo
│   ├── fiber/              # Fiber v2
│   ├── fiberv3/            # Fiber v3
│   ├── chi/                # Chi
│   ├── gf/                 # GoFrame
│   ├── kratos/             # Kratos
│   ├── hertz/              # Hertz
│   └── iris/               # Iris
│
├── examples/               # 示例项目
│   ├── quick-start/        # 快速开始
│   ├── token-styles/       # Token 风格演示
│   ├── security-features/  # 安全特性演示
│   ├── oauth2-example/     # OAuth2 完整示例
│   ├── annotation/         # 注解使用
│   ├── jwt-example/        # JWT 示例
│   ├── redis-example/      # Redis 示例
│   ├── listener-example/   # 事件监听示例
│   └── gin/echo/fiber/...  # 框架集成示例
│
└── docs/                   # 文档
    ├── tutorial/           # 教程
    ├── guide/              # 使用指南
    ├── api/                # API 文档
    ├── design/             # 设计文档
    └── migration/          # 升级指南
```

## 📚 文档与示例

### 📖 详细文档

- [快速开始](docs/tutorial/quick-start_zh.md) — 5 分钟上手
- [登录认证](docs/guide/authentication_zh.md) — 登录认证详解
- [路径鉴权](docs/guide/path-auth_zh.md) — 路径鉴权详解
- [权限验证](docs/guide/permission_zh.md) — 权限系统详解
- [注解使用](docs/guide/annotation_zh.md) — 装饰器模式详解
- [事件监听](docs/guide/listener_zh.md) — 事件系统详解
- [JWT 使用](docs/guide/jwt_zh.md) — JWT Token 详解
- [Redis 存储](docs/guide/redis-storage_zh.md) — Redis 存储配置
- [Nonce 防重放](docs/guide/nonce_zh.md) — Nonce 防重放攻击
- [Refresh Token](docs/guide/refresh-token_zh.md) — 刷新令牌机制
- [OAuth2](docs/guide/oauth2_zh.md) — OAuth2 授权详解
- [升级指南：v0.2.x → v0.3.0](docs/migration/v0.3_zh.md) — 迁移说明

### 📋 API 文档

- [StpUtil API](docs/api/stputil_zh.md) — 全局工具类完整 API

### 💡 示例项目

| 示例 | 说明 | 路径 |
|------|------|------|
| ⚡ 快速开始 | Builder + StpUtil 最简使用 | [examples/quick-start/](examples/quick-start/) |
| 🎨 Token 风格 | 9 种 Token 生成风格演示 | [examples/token-styles/](examples/token-styles/) |
| 🔒 安全特性 | Nonce / RefreshToken / OAuth2 | [examples/security-features/](examples/security-features/) |
| 🔐 OAuth2 示例 | 完整 OAuth2 授权码流程 | [examples/oauth2-example/](examples/oauth2-example/) |
| 📝 注解使用 | 装饰器模式详解 | [examples/annotation/](examples/annotation/) |
| 🔑 JWT 示例 | JWT Token 使用 | [examples/jwt-example/](examples/jwt-example/) |
| 💾 Redis 示例 | Redis 存储配置 | [examples/redis-example/](examples/redis-example/) |
| 🎧 事件监听 | 事件系统使用 | [examples/listener-example/](examples/listener-example/) |
| 🌐 Gin（简版） | Gin 最简集成示例 | [examples/gin/gin-simple/](examples/gin/gin-simple/) |
| 🌐 Gin（完整） | Gin 配置化集成示例 | [examples/gin/gin-example/](examples/gin/gin-example/) |
| 🌐 Echo | Echo 框架集成 | [examples/echo/echo-example/](examples/echo/echo-example/) |
| 🌐 Fiber | Fiber v2 框架集成 | [examples/fiber/fiber-example/](examples/fiber/fiber-example/) |
| 🌐 Fiber v3 | Fiber v3 框架集成 | [examples/fiberv3/fiberv3-example/](examples/fiberv3/fiberv3-example/) |
| 🌐 Chi | Chi 框架集成 | [examples/chi/chi-example/](examples/chi/chi-example/) |
| 🌐 GoFrame | GoFrame 框架集成 | [examples/gf/](examples/gf/) |
| 🌐 Kratos | Kratos 框架集成 | [examples/kratos/kratos-example/](examples/kratos/kratos-example/) |
| 🌐 Hertz | Hertz 框架集成 | [examples/hertz/hertz-example/](examples/hertz/hertz-example/) |
| 🌐 Iris | Iris 框架集成 | [examples/iris/iris-example/](examples/iris/iris-example/) |

### 💾 存储方案

- [Memory 存储](storage/memory/) — 用于开发环境
- [Redis 存储](storage/redis/) — 用于生产环境

## 📄 许可证

Apache License 2.0

## 🙏 致谢

参考 [sa-token](https://github.com/dromara/sa-token) 设计

### 贡献者

特别感谢以下贡献者：

- [@qprodn](https://github.com/qprodn)
- [@Zany2](https://github.com/Zany2)
- [@zyw](https://github.com/zyw)
- [@nuanxinqing123](https://github.com/nuanxinqing123)
- [@vera-byte](https://github.com/vera-byte)
- [@MoLing-Dong](https://github.com/MoLing-Dong)

## 📞 支持

- 💬 问题反馈: [GitHub Issues](https://github.com/sa-tokens/sa-token-go/issues)
- 📖 文档: [docs/](docs/)
