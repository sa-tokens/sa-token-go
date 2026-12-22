# Changelog | 更新日志

## v0.3.0 (unreleased | 未发布)

Breaking release. Upgrade steps: [English](docs/migration/v0.3.md) · [中文](docs/migration/v0.3_zh.md)
包含破坏性变更，升级步骤见上面两份迁移文档。

### Changed | 变更

- Go 1.26 is the minimum. | 最低 Go 版本为 1.26。
- `adapter.Storage` v2: `context.Context` first, string values, atomic `SetNX` / `GetDel`. | 存储接口升级为 v2。
- Every storage-reaching method takes `ctx`. | 所有访问存储的方法首参为 `ctx`。
- `New(storage, opts...)` and `Builder.Build()` return errors. | 构造函数返回错误。
- The 10 framework integrations share `core/httpx`. | 10 个框架集成共用 `core/httpx`。
- `stputil` and the framework re-exports are generated; login ids are type checked. | `stputil` 与框架再导出改为生成，登录标识受类型检查。

### Added | 新增

- Account terminal index, `adapter.SetStore`. | 账号终端索引。
- `stputil.Register`, `Type`, `FromContext`. | 账号体系注册表与请求内取当前登录者。
- `core/adapter/storagetest` conformance suite. | 存储驱动一致性测试套件。

### Removed | 移除

- `LoginHandler` in every integration. | 各框架的 `LoginHandler`。
- `Builder.TryBuild` / `MustBuild`, `RequestContext.MustGet`.

### Security | 安全

See "Security fixes (P3)" in the migration guides for the behaviour changes. | 行为变化见迁移文档的“安全修复（P3）”。

- SSO requires signed, registered clients and a credential checker. | SSO 要求签名、已登记的客户端和凭证校验。
- OAuth2: PKCE, refresh rotation, authenticated revocation, implicit and password grants off. | OAuth2 支持 PKCE、刷新轮换、撤销需认证，隐式与密码模式默认关闭。
- Refresh tokens rotate, detect reuse and are revoked with their sessions. | 刷新令牌轮换、检测重放，并随会话撤销。
- One-time values are atomic; signatures require a fresh timestamp and nonce. | 一次性凭证原子化；签名要求新鲜时间戳与 nonce。
- `ActiveTimeout` and bans are enforced on every login check. | 每次登录校验都执行活跃超时与封禁检查。
- No default JWT secret, no token in error text, query tokens off by default. | 无默认 JWT 密钥，错误不带 Token，默认不读查询参数。
- Path rules match whole segments; logout handlers revoke the request's token. | 路径规则按段匹配；登出处理器撤销请求中的 Token。

### Fixed | 修复

- **Security:** a JWT's `exp` follows its own lifetime (remember-me, refresh-issued access token), not always `Timeout`. | JWT 的 `exp` 按该令牌实际有效期签发（记住我、刷新签发的访问令牌），不再一律取 `Timeout`。
- **Security:** every JWT carries a random `jti`. Two issued within one second were identical, which revived signed-out tokens and hid rotated ones from logout. | 每个 JWT 带随机 `jti`。此前同一秒内签发的两个令牌完全相同，会让已登出的令牌复活，轮换出的令牌无法被登出撤销。
- Library code no longer panics or prints. | 库代码不再 panic、不再直接打印。
- **Security:** renewing a token can no longer revive one that is being kicked out or replaced. | 续期不再能让正在被踢下线或顶下线的 Token 复活。
- Ban checks, one-time credentials and revocations fail closed on storage errors. | 封禁检查、一次性凭证与撤销在存储故障时拒绝放行。
- A new login keeps the account session; renewal and role grants never shorten it; the Token-Session is renewed with its token. | 登录保留账号 Session，续期与授权不缩短它，Token-Session 随 Token 续期。
- `IsConcurrent=false` displaces the previous session even with `IsShare`. | 关闭并发登录后即使开启 `IsShare` 也会顶掉旧会话。
- `Disable` writes the ban before revoking; leftovers of expired tokens no longer fail logout. | `Disable` 先写封禁；过期 Token 的残留不再让登出失败。
- SSO: the client names itself at `/sso/auth`, and single logout covers every device. | SSO 客户端跳转时带上标识，单点登出覆盖所有设备。
- Fixes in the chi and gf integrations, the memory driver and the OAuth2 grants. | chi、gf 集成、内存驱动与 OAuth2 授权流程的修复。
