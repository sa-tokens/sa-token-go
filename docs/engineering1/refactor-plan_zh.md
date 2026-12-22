# sa-token-go 架构重构与安全加固计划（v0.3.0）

> 状态：决策已确认（见 §9），待开工 · 基线：`main@a743ee2`（v0.2.4）· 日期：2026-12-19
>
> 本计划基于对 `core/`、`stputil/`、`storage/`、`plugins/sso/`、`integrations/gin` 的逐文件阅读，
> 其余 9 个 integration 只做了结构比对（`plugin.go` / `context.go` / `export.go` 与 gin 同构）。
> 所有漏洞条目均来自**读代码**，尚未编写 PoC 复现；每条在修复 PR 中先补一个失败用例再修。

## 0. 执行顺序（已确认）

顺序：**先改架构 → 再修代码 → 最后处理漏洞**。

| 阶段 | 内容 | 对应章节 | 目标版本 |
|---|---|---|---|
| P0 | 基线与护栏：特征测试、存储一致性测试、CI 加固、依赖更新 | §3.3、§3.4 | 不发版 |
| P1 | 新架构落地（存储适配层、Manager 拆分、stputil 重做、`core/httpx`） | §3 | v0.3.0-alpha |
| P2 | 修代码：清除全部 `panic`、竞态与未使用声明、现代化语法 | §5、§6、§7 | v0.3.0-beta |
| P3 | 安全漏洞修复 | §4、§10 | v0.3.0-rc → v0.3.0 |

章节编号沿用初稿，所以正文顺序是「架构 → 漏洞清单 → panic → 质量 → 现代化」，执行顺序以上表为准。

这个顺序带来两点需要知道的后果：

- 漏洞修复排在最后，v0.3.0 发布前 v0.2.x 用户一直暴露在 S1–S6 之下。建议现在就在 README 与 SSO 文档里加一条醒目提示：
  `plugins/sso` 的处理器与各 integration 的 `LoginHandler` 不可直接用于生产。这只改文档，不动代码。
- 一部分漏洞会随架构改造**顺带消失**，不必等到 P3：S7 的存储契约部分、S12（键片段校验）、S17（`Clear`）、S27 的索引部分、
  S4（删除 `LoginHandler`）、S6（loginID 类型约束）。P3 只处理剩下的。

---

## 1. 先回答：升到 Go 1.25 后，老版本 Go 还能用吗？

结论：**「为了兼容老版本所以保留 `interface{}`」这个前提已经不成立，保留它不带来任何兼容性。**

事实核对：

- 全部 15 个库模块的 `go.mod` 都是 `go 1.25.0`，CI 也只跑 1.25。
  `core/go.mod` 的变更历史：`1.21`（2025-10）→ `1.23.0`（2025-11）→ `1.24.0` → `1.25.0`（2026-05-14，v0.1.9 前后）。
- `go` 指令从 Go 1.21 起是**强制的最低版本**：
  - Go 1.21–1.24 的用户：默认 `GOTOOLCHAIN=auto`，会自动下载 1.25 工具链来编译，能用，但实际跑的是 1.25。
    若其环境设置了 `GOTOOLCHAIN=local`（很多企业内网如此），直接报错无法构建。
  - Go 1.20 及更早：无法构建。
- `any` 是 `interface{}` 的别名，Go 1.18 引入，两者在类型系统里完全等价，互相赋值、实现接口都不受影响。
  仓库里 `core/adapter/storage.go` 已经在用 `any`，`core/utils` 已经在用泛型，所以即使不看 `go.mod`，代码本身也早已要求 ≥1.18。
- 因此：把 277 处 `interface{}` 换成 `any` **不改变任何用户的可用性**；继续保留也**不会让老版本用户多一个能用**。

真正的兼容性决策是「`go` 指令定多少」，不是写法：

| 方案 | 效果 | 评价 |
|---|---|---|
| 保持 `go 1.25.0`（建议） | 可使用 1.25 及之前的全部标准库特性 | Go 官方只维护最近两个大版本，1.25 已经比官方支持线更宽 |
| 降到 `go 1.23` | 多覆盖两个已停止维护的版本 | 需确认 gin / hertz / kratos 等依赖自身的最低版本，且要放弃 1.24/1.25 的 API；收益小 |
| 给老用户留出路 | 文档注明：Go < 1.25 请使用 v0.1.8 及之前的 tag | 零成本，建议做 |

CI 建议改为矩阵 `1.25.x` / `stable`，保证声明的最低版本真的能编过。

---

## 2. 现状问题总览（比上一轮分析更准确的版本）

上一轮的几条结论需要修正：

- 「默认 JWT 密钥不报错」只对了一半：`Config.Validate()` 已经校验 JWT 密钥非空，但**只有 Builder 调用它**，
  `manager.NewManager(storage, cfg)` 不校验，仍会落到 `DefaultJWTSecret`。
- 「`GetRoleList` 是 Bug」：它调用包级全局函数而不是 `s.manager`，在**多账号体系**（`MultiStpLogic`）下会读到全局账号体系的角色，
  单账号体系下结果恰好正确。
- 真正严重的问题当时没有发现，集中在 SSO 插件、刷新令牌、存储契约上，见 §4。

架构层面的根因只有四个，后面的大多数漏洞和 Bug 都是它们的症状：

1. **存储契约太弱**（`core/adapter/storage.go`）：没有 `context`、没有原子操作、`Exists` 吞掉错误、值类型是 `any`。
   后果：一次性凭证无法原子消费；Redis 故障时鉴权判断失效方向不可控；
   OAuth2 授权码与 SSO 票据把结构体指针直接塞进存储，只有内存存储能跑，换成 Redis 就失败（无 `MarshalBinary`）。
2. **键的拼接散落各处**：`manager`、`session`、`security/*`、`oauth2`、`sso` 各自拼前缀，已经出现不一致
   （`KeyPrefix` 为空时回退成不带冒号的 `"satoken"`，产生 `satokentoken:xxx`；same-token 用 `prefix + ":"`，默认配置下得到 `satoken::var:same-token`），
   并且 loginID / device 未做任何校验就进入 `SCAN` 模式串。
3. **进程级全局可变状态**：`stputil.globalLogic`、`manager.globalStpInterface`。
   后者让多账号体系共用同一个权限数据源，且读写无同步。
4. **同一份逻辑手工复制多份**：`Login` 与 `LoginRememberMe`（110 行几乎逐行相同，且后者漏了登录数上限的二次检查）；
   `stputil.go` ↔ `stplogic.go` ↔ `Manager`；10 个 `integrations/*/export.go`（每个约 364 行）；
   `Builder` 复制了 `Config` 的 23 个字段和整段校验，并且**漏掉了之后新增的 15 个配置项**（`TokenPrefix`、`LoginType`、`ReplacedRange` 等无法通过 Builder 设置）。

测试基线（`go test -race -cover`，全部通过）：`core/manager` 29.6%，`core/builder` 0%，`core/oauth2` 41.8%，
`plugins/sso/server` 22.6%，`storage/memory` 28.6%。重构 `manager` 之前必须先补特征测试。

---

## 3. P1：目标架构

### 3.1 分层

```
┌──────────────────────────────────────────────────────────────┐
│ integrations/*         每个框架只剩「适配器」：约 100 行        │
│   Context 适配 + 把 core/httpx 的决策翻译成框架的响应           │
└───────────────┬──────────────────────────────────────────────┘
                │
┌───────────────▼───────────────┐   ┌──────────────────────────┐
│ core/httpx（新）               │   │ stputil                  │
│ 与框架无关的鉴权决策：           │   │ 全局门面，go:generate 生成 │
│ 读 Token、注解求值、路径匹配、   │   │ 无 panic，未初始化返回错误  │
│ 错误 → HTTP 状态映射            │   └────────────┬─────────────┘
└───────────────┬───────────────┘                │
                └──────────────┬─────────────────┘
┌──────────────────────────────▼───────────────────────────────┐
│ core/manager.Manager：组合根 + 对外门面（方法名保持）            │
│   manager.New(storage, opts...) (*Manager, error)             │
├───────────────────────────────────────────────────────────────┤
│ core/internal/*（不对外）                                      │
│  auth      登录/登出/踢人/顶号，统一登录流水线                    │
│  authz     权限、角色、StpInterface（每个 Manager 一份）         │
│  disable   封禁、分级封禁                                       │
│  renew     续期调度（有界并发）                                  │
│  keys      唯一的键布局定义 + 键片段校验                          │
│  codec     值的 JSON 编解码（存储里只出现 string）               │
├───────────────────────────────────────────────────────────────┤
│ core/session · core/security · core/oauth2 · core/token        │
├───────────────────────────────────────────────────────────────┤
│ core/adapter.Storage（v2 契约）                                │
└───────────────┬───────────────────────────┬───────────────────┘
        storage/memory               storage/redis
```

### 3.2 设计决策

#### A1. 存储适配层重做（其余改动的地基）

现在的 `adapter.Storage` 同时承担三个角色：驱动要实现的接口、核心逻辑直接调用的 API、值的序列化约定（`any`）。
三者绑在一起，所以每个调用点都要自己处理「键不存在是 nil 还是 error」「值是字符串还是结构体指针」「出错算通过还是拒绝」，
已知的存储类 Bug 几乎都出在这里。新的适配模式把它拆成三层：

```
core 各组件（auth / session / security / oauth2 / sso）
        │  只依赖 *store.Store，不再直接碰驱动
┌───────▼─────────────────────────────────────────────────┐
│ core/internal/store.Store          门面，唯一的调用入口    │
│  · 加前缀（只在这一层加一次）                              │
│  · 编解码：GetJSON[T] / SetJSON[T]，驱动里只出现 string    │
│  · 错误归一：驱动的「键不存在」统一成 errs.ErrNotFound      │
│  · 能力探测：驱动支持集合/扫描就用，不支持走回退实现          │
│  · 一次性凭证：Consume(key)、Reserve(key, ttl) 语义化封装  │
└───────┬─────────────────────────────────────────────────┘
        │  adapter.Storage（驱动接口，10 个方法）
        │  + 可选能力接口 adapter.SetStore / adapter.Scanner / io.Closer
┌───────▼──────────┐  ┌──────────────────┐  ┌───────────────┐
│ storage/memory   │  │ storage/redis    │  │ 第三方驱动      │
└──────────────────┘  └──────────────────┘  └───────────────┘
```

驱动接口（第三方只需要实现这一个）：

```go
// Storage is the driver contract a storage backend implements.
// Storage 是存储后端需要实现的驱动契约。
//
// Implementations must be safe for concurrent use. A missing key is reported
// with ErrNotFound, never with an empty value and a nil error.
// 实现必须并发安全。键不存在时必须返回 ErrNotFound，不允许返回「空值 + nil 错误」。
type Storage interface {
	// Get returns the value stored at key | 读取键对应的值
	Get(ctx context.Context, key string) (string, error)
	// Set stores value with ttl; ttl <= 0 means no expiration | 写入键值；ttl <= 0 表示永不过期
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	// SetNX stores value only when key is absent and reports whether it was stored.
	// SetNX 仅当键不存在时写入，并返回是否写入成功（用于防重放等一次性场景）。
	SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error)
	// SetKeepTTL replaces the value and keeps the remaining TTL | 替换值并保留剩余 TTL
	SetKeepTTL(ctx context.Context, key, value string) error
	// GetDel atomically reads and deletes key | 原子地读取并删除键（一次性凭证的消费）
	GetDel(ctx context.Context, key string) (string, error)
	// Delete removes keys; missing keys are not an error | 删除键；键不存在不算错误
	Delete(ctx context.Context, keys ...string) error
	// Exists reports whether key exists | 判断键是否存在
	Exists(ctx context.Context, key string) (bool, error)
	// Expire resets the TTL of key | 重设键的 TTL
	Expire(ctx context.Context, key string, ttl time.Duration) error
	// TTL returns the remaining lifetime of key | 返回键的剩余存活时间
	TTL(ctx context.Context, key string) (time.Duration, error)
	// Ping checks connectivity | 检查存储是否可达
	Ping(ctx context.Context) error
}
```

可选能力（驱动按需实现，`store.Store` 用类型断言探测）：

| 接口 | 方法 | 用途 | 驱动不支持时 |
|---|---|---|---|
| `adapter.SetStore` | `SAdd` / `SRem` / `SMembers` | 账号终端索引（A4） | 用一个 JSON 数组键 + `SetNX` 自旋锁模拟；文档注明性能较差 |
| `adapter.Scanner` | `Scan(ctx, pattern) iter.Seq2[string, error]` | 管理端搜索 | 搜索接口返回 `ErrFeatureNotSupported` |
| `io.Closer` | `Close()` | 释放连接、停止清理协程 | 跳过 |

配套调整：

- 驱动构造函数返回具体类型（`*memory.Storage`、`*redis.Storage`），调用方才拿得到 `Close`。
  redis 驱动接收 `redis.UniversalClient`，单机、哨兵、集群共用一份实现。
- `Clear()` 从接口删除。redis 现在的实现是 `SCAN * + UNLINK`，会清空整个库。测试用 `memory.Storage.Reset()`。
- 提供 `adapter.FromLegacy(old)` 把 v1 驱动包成 v2：原子操作用进程内互斥退化实现，
  文档明确写出「多实例部署下不安全，仅供过渡」。

**怎样保证不引入新 Bug。** 存储层改动的风险在于语义悄悄变了而测试没覆盖到，所以靠四道防线，而不是靠小心：

1. **驱动一致性测试套件** `storage/storagetest`：一个 `Run(t, func() adapter.Storage)`，把契约里的每句话写成用例
   （不存在的键、TTL 边界、`SetKeepTTL` 对不存在的键、`SetNX` 并发只有一个成功、`GetDel` 并发只有一个拿到值、
   值里含换行与非 UTF-8 字节、`ctx` 取消等）。memory、redis、`FromLegacy` 三者跑同一套；第三方驱动也可以直接引用。
   redis 用真实实例跑（CI 起 service container），不用 mock。
2. **存量数据格式的金样测试**：把 v0.2.4 实际写进 Redis 的各类值（TokenInfo、Session、封禁记录、续期标记、
   被踢/被顶的标记串）原样存成 `testdata/`，新代码必须能读出同样的结果。这保证滚动升级时老数据可读。
   OAuth2 授权码与 SSO 票据是例外：旧版在 Redis 上本来就写不进去，没有存量数据需要兼容。
3. **绞杀式迁移，每一步都能单独回滚**，不做一次性替换：

   | 步 | 改动 | 行为是否变化 |
   |---|---|---|
   | ① | 写一致性套件与金样测试，先让它们在 v1 驱动上通过（暴露的差异逐条记录） | 否 |
   | ② | 引入 `store.Store`，内部仍调用 v1 驱动 | 否 |
   | ③ | 逐包把调用点从驱动改到 `store.Store`（manager → session → security → oauth2 → sso，每包一个 PR） | 否 |
   | ④ | memory、redis 实现 v2 接口，`store.Store` 切到 v2；v1 接口改名为 `LegacyStorage` | 仅错误归一 |
   | ⑤ | 一次性凭证改用 `Consume` / `Reserve`；鉴权路径按错误类型 fail-closed | 是（即 S7、S8 的修复，带各自的失败用例） |

   第 ③ 步结束后，核心代码里不再有任何地方直接调用驱动，第 ④ 步换接口时编译器会指出全部遗漏。
4. **故障注入驱动** `storagetest.Faulty`：按次数或按方法返回错误。用它给每个鉴权入口写一条
   「存储出错时必须拒绝」的用例，防止以后再出现 fail-open。

#### A2. 键布局集中到 `core/internal/keys`

- 一个 `Builder` 类型持有前缀，提供 `Token(tok)`、`Account(loginID, device)`、`Session(loginID)` 等方法，其余包不再拼字符串。
- 保持现有键布局，已有数据无需迁移；只修两处不一致（空前缀、same-token 双冒号），在迁移文档中列出新旧键名。
- 入口校验：loginID、device、token、service 片段拒绝空串、控制字符、glob 元字符 `* ? [ ] \`；device 另外拒绝 `:`。
  校验失败返回 `errs.ErrInvalidLoginID` / `errs.ErrInvalidDevice`（这两个哨兵已经存在但目前无人使用）。

#### A3. Manager 拆分，门面保留

- `Manager` 的导出方法名不变（P1 不动签名的部分见 A6），内部委托给 `core/internal/*` 的服务。
- 构造函数改为函数式选项并返回错误：

```go
// New builds a Manager and validates its configuration.
// New 创建 Manager 并校验配置。
func New(storage adapter.Storage, opts ...Option) (*Manager, error)

// WithConfig sets the configuration; DefaultConfig is used when omitted.
// WithConfig 设置配置；不传则使用 DefaultConfig。
func WithConfig(cfg *config.Config) Option

// WithStpInterface sets the permission data source of this Manager only.
// WithStpInterface 设置权限数据源，仅对当前 Manager 生效（不再是进程级全局）。
func WithStpInterface(src StpInterface) Option

// WithLogger sets the logger; logs are discarded when omitted.
// WithLogger 设置日志器；不传则丢弃日志。
func WithLogger(l *slog.Logger) Option
```

- `NewManager(storage, cfg) *Manager` 保留并标记 `Deprecated`，内部调用 `New`；构造失败时返回一个
  「不可用 Manager」（见 §5 的空对象方案），而不是 panic 或带病运行。
- 登录流水线合并：`Login`、`LoginRememberMe`、`LoginByToken` 共用一个内部 `login(ctx, loginParams)`。
- 库内 37 处 `fmt.Print*` 改为 `slog`，默认不输出。
- `Manager.Close(ctx) error`：停止续期池、等待异步监听器、幂等。

#### A4. 账号终端索引，登录路径不再 `SCAN`

现在每次 `Login`（配置了 `MaxLoginCount` 时）、`Disable`、`Replaced` 都对整个键空间做 `SCAN account:{loginID}:*`，
Redis 数据量大时既慢又会被 3 秒操作超时截断。改为用 `SetStore` 维护 `{prefix}terminal:{loginID}` 集合，
登录时 `SAdd`，登出/踢人/过期清理时 `SRem`，读取时过滤掉已失效的成员。存储不支持 `SetStore` 时回退到 `Scanner`。

#### A5. `context.Context` 传播（已确认：方案甲）

`Manager` 所有做 IO 的方法首参加 `ctx context.Context`，不保留无 `ctx` 的旧方法。
`stputil` 的做法见 A8。中间件把请求的 `ctx` 传下去，于是请求取消、超时、链路追踪都能到达存储层。
这是破坏性变更，写入迁移文档，并提供一条 `gofmt -r` / `gopatch` 规则帮用户批量改调用。

#### A6. `RequestContext` 接口瘦身

`adapter.RequestContext` 有 22 个方法，`core` 与 `plugins` 实际只用到 `GetHeader`、`GetCookie`、`GetQuery`、`GetPostForm`、
`GetPath`、`GetURL`、`Set`。按使用方拆成小接口（`TokenSource`、`FormReader`、`ValueSetter`），大接口保留一个版本并标记 `Deprecated`。
`MustGet`（契约要求 panic）在 v0.3 从接口移除。

#### A7. `core/httpx`：10 个 integration 共用一份鉴权逻辑

把 `AuthMiddleware`、`PathAuthMiddleware`、`PermissionRequired`、`RoleRequired`、注解求值、错误到 HTTP 状态的映射
抽成与框架无关的函数，返回一个 `Decision{Allow bool, Status int, Code int, Message string, LoginID string}`。
各 integration 只负责：构造适配器 → 调用 `httpx` → 按框架方式写响应。
`Annotation.Validate()` 改为返回 `error`。

#### A8. stputil 重做

现状（非测试代码 2089 行）：`stputil.go` 的 120 多个全局函数逐个转发给 `stplogic.go` 的同名方法，后者再逐个转发给 `Manager`，
三层都是手写。问题不只是重复：全局变量读写无同步、未初始化就 panic 或空指针、loginID 是 `interface{}` 且转换有洞（S6）、
`MultiStpLogic` 自带一把锁和一个没用的 `storage` 字段、`safe.go` / `switch.go` / `disable_level.go` 又各写了一遍转发。

重做后的形态：

```go
// LoginID is the set of types accepted as a login identifier.
// LoginID 是可以作为登录标识的类型集合。
type LoginID interface {
	~string | ~int | ~int8 | ~int16 | ~int32 | ~int64 |
		~uint | ~uint8 | ~uint16 | ~uint32 | ~uint64
}

// Login signs in id on the default account type and returns the new token.
// Login 在默认账号体系下登录 id，返回新签发的 Token。
func Login[T LoginID](id T, device ...string) (string, error)

// WithContext returns a handle whose calls carry ctx to the storage.
// WithContext 返回一个句柄，经由它发起的调用会把 ctx 带到存储层。
func WithContext(ctx context.Context) *Session

// Type returns the logic registered for loginType; an unknown type yields
// a logic whose every call fails with ErrNotInitialized.
// Type 返回 loginType 对应的账号体系；未注册的类型返回一个所有调用都以 ErrNotInitialized 失败的实例。
func Type(loginType string) *StpLogic
```

| 方面 | 现在 | 重做后 |
|---|---|---|
| 层数 | 全局函数 → `StpLogic` → `Manager`，全部手写 | 手写约 150 行（初始化、注册表、ID 转换）；其余由生成器产出 |
| loginID | `interface{}`，运行时转换，不认识的类型变成 `""` | 包级函数用泛型约束 `LoginID`，传错类型**编译不过**；`StpLogic` 的方法收 `string` |
| 全局状态 | 裸指针 + 一把只用了一半的锁 + 未使用的 `sync.Once` | `atomic.Pointer[StpLogic]`，读路径无锁 |
| 未初始化 | 15 处显式 panic，约 100 处空指针 | 空对象：返回 `ErrNotInitialized`，布尔类返回 `false`（§5） |
| 多账号体系 | `MultiStpLogic` 需要自己 `New`、自己保管 | 包内注册表：`stputil.Register("admin", mgr)` 后用 `stputil.Type("admin").Login(...)`；`MultiStpLogic` 保留一个版本并标记 `Deprecated` |
| `ctx` | 无 | 全局函数签名不带 `ctx`（内部用 `context.Background()`）；需要取消与超时的用 `stputil.WithContext(ctx).Login(...)` |
| 请求内取当前登录者 | `GetLoginID(token)` 需要自己取 Token | 增加 `stputil.FromContext(ctx)`，中间件把鉴权结果放进 `ctx`，业务代码不再碰 Token 字符串 |
| 文件 | 7 个手写文件 | `stputil.go`（手写）+ `zz_generated_*.go` |

生成器 `internal/cmd/genfacade`（只在开发期使用，不进入用户依赖）读取 `Manager` 的方法集，产出：

- `stputil` 的全局函数、`StpLogic` 方法、`Session` 方法；
- `integrations/*/zz_generated_export.go`（替换 10 份手写的 `export.go`）。

每个生成的函数带中英双语注释（从 `Manager` 对应方法的注释复制）。CI 增加 `go generate ./... && git diff --exit-code`，
杜绝手工漂移（`GetRoleList` 那类不一致就是漂移造成的）。

防回归的两道检查：

- **导出面快照**：重做前先把 `stputil` 当前的全部导出符号记成一份清单，重做后逐个核对，
  每个符号要么保留、要么在迁移文档里有一行说明去向。用 `apidiff` 在 CI 里跑。
- **未初始化全量测试**：由生成器同时生成一份测试，在未初始化状态下把每个门面函数调用一遍，断言不 panic 且返回约定的零值或错误。

对用户可见的变化只有一处：把 `interface{}` / `any` 类型的变量直接传给 `stputil.Login` 的代码需要先转成具体类型。
直接传 `int`、`int64`、`string` 字面量或变量的写法不受影响。

#### A9. 错误单一来源

- 哨兵只在 `core/errs` 定义，统一用 `errors.New`（现在是 `fmt.Errorf`）。**错误文本不改**（遵守 `style-variance.md` 的禁区）。
- 消除同名不同值：`session.ErrSessionNotFound` 与 `errs.ErrSessionNotFound` 文本相同但不是同一个值，
  `errors.Is(err, core.ErrSessionNotFound)` 对 session 包返回的错误为 `false`。
  `session`、`security`、`oauth2`、`token`、`storage/memory` 的本地哨兵全部改为指向 `errs` 的别名。
- `core/errors.go` 的再导出保留（用户侧入口）；`manager` 包里的第三层别名标记 `Deprecated`，下个版本删除。

#### A10. Config 与 Builder

- `Builder` 内部只持有一个 `*config.Config`，方法直接写它，`Validate` 只有 `Config.Validate` 一份。
  这样 Builder 自动覆盖全部配置项。
- `ReplacedRange`、`OverflowLogoutMode` 改为具名类型加常量，`Validate` 拒绝未知值（现在是自由字符串，写错静默走默认分支）。
- `Config.Validate()` 不再修改接收者（现在会悄悄改写 `MaxRefresh`），规范化挪到单独的 `Normalize()`。
- `Build()` 改为返回 `(*Manager, error)`，删除 `MustBuild` 与 `TryBuild`（已确认）。仓库内约 20 处调用同步修改。
- 所有构造路径（`New`、`NewManager`、`Builder`）都经过 `Validate`。

### 3.3 P0 与 P1 的 PR 拆分

每个 PR 只做结构**或**行为之一，目标 100–500 行，`go build / vet / test -race` 全绿后合入 `refactor/v0.3` 分支。

| # | PR | 性质 | 依赖 |
|---|---|---|---|
| 1 | P0：依赖更新（§3.4），每个模块一个提交 | 依赖 | — |
| 2 | P0：CI 矩阵、`govulncheck`、固定 golangci-lint 版本、redis service container | CI | — |
| 3 | P0：`manager` / `builder` / `oauth2` / `sso` 特征测试，覆盖登录、踢人、顶号、封禁、续期、溢出策略 | 测试 | 1 |
| 4 | P0：`storage/storagetest` 一致性套件 + 存量数据金样 + 故障注入驱动（A1 步 ①） | 测试 | 1 |
| 5 | P0：`stputil` 导出面快照 + `apidiff` | 测试 | — |
| 6 | `core/internal/keys` + 全仓替换手工拼键（不改键名） | 结构 | 3 |
| 7 | 修两处键名不一致 + 键片段校验 + 迁移说明 | 行为 | 6 |
| 8 | `core/internal/store.Store`，内部仍用 v1 驱动（A1 步 ②） | 结构 | 4 |
| 9–13 | 调用点迁到 `store.Store`：manager、session、security、oauth2、sso 各一个 PR（A1 步 ③）；OAuth2 与 SSO 同时改存 JSON | 结构 | 8 |
| 14 | 驱动接口 v2：memory、redis、`FromLegacy`；驱动构造函数返回具体类型；删除 `Clear`（A1 步 ④） | 结构，破坏性 | 9–13 |
| 15 | `Manager` 方法加 `ctx`；`integrations` 跟随 | 结构，破坏性 | 14 |
| 16 | `manager.New` + 选项；`StpInterface`、Logger 实例化；删除全局 `globalStpInterface` | 结构 | 15 |
| 17 | 拆出 `internal/auth`，合并三个登录函数 | 结构 | 16 |
| 18 | 拆出 `internal/authz`、`internal/disable`、`internal/renew` | 结构 | 17 |
| 19 | 终端索引（A4），保存账号的全部 Token | 行为 | 14, 17 |
| 20 | `Builder` 包裹 `Config`；`Build()` 返回错误；枚举类型；`Validate` 去副作用 | 行为，破坏性 | 16 |
| 21 | 错误单一来源（A9） | 结构 | — |
| 22 | `core/httpx` + gin 迁移（样板）；删除 `LoginHandler` | 结构 | 15 |
| 23–31 | 其余 9 个 integration 逐个迁移（文件互不相交，可并行）；各自删除 `LoginHandler` | 结构 | 22 |
| 32 | `genfacade` 生成器 | 结构 | 18 |
| 33 | stputil 重做（A8） | 结构，破坏性 | 32, 5 |
| 34 | `RequestContext` 瘦身，移除 `MustGet` | 结构，破坏性 | 23–31 |
| 35 | `docs/design/architecture*.md` 重写 + `docs/migration/v0.3_zh.md` 与英文版 | 文档 | 全部 |

### 3.4 依赖更新（P0 第一个 PR）

2026-12-19 查询 Go 模块代理得到的直接依赖现状：

| 模块 | 依赖 | 当前 | 最新 | 备注 |
|---|---|---|---|---|
| core | `golang-jwt/jwt/v5` | v5.3.1 | v5.4.0 | |
| core | `panjf2000/ants/v2` | v2.12.0 | v2.12.1 | |
| core | `google/uuid` | v1.6.0 | v1.6.0 | 已最新 |
| 多个 | `stretchr/testify` | v1.11.1 | v1.12.1 | 仅测试 |
| storage/redis | `redis/go-redis/v9` | v9.19.0 | v9.24.1 | 跨 5 个小版本，升级后跑一致性套件 |
| integrations/gin | `gin-gonic/gin` | v1.12.0 | v1.12.0 | **直接依赖已是最新**；需要更新的是它带进来的间接依赖 |
| integrations/echo | `labstack/echo/v4` | v4.15.2 | v4.16.6 | echo 已有 v5（v5.5.0），是另一个模块路径，见下 |
| integrations/fiber | `gofiber/fiber/v2` | v2.52.13 | v2.52.16 | |
| integrations/fiberv3 | `gofiber/fiber/v3` | v3.4.0 | v3.8.0 | 跨 4 个小版本，重点回归 |
| integrations/gf | `gogf/gf/v2` | v2.10.2 | v2.10.7 | |
| integrations/go-zero | `zeromicro/go-zero` | v1.10.1 | v1.11.0 | |
| integrations/hertz | `cloudwego/hertz` | v0.10.4 | v0.10.6 | |
| integrations/iris | `kataras/iris/v12` | v12.2.11 | v12.2.12 | |
| integrations/kratos | `go-kratos/kratos/v2` | v2.9.2 | v2.9.2 | 已最新 |

做法：

- 每个模块执行 `go get -u ./... && go mod tidy`，间接依赖一并更新；`examples/` 下各模块同样处理。之后 `go work sync`。
- 每个模块单独提交，单独跑 `go build ./... && go vet ./... && go test -race ./...`，哪个升级引入了不兼容一眼能看出来。
- 升级后跑一次 `govulncheck ./...`，结果记入 PR 描述。
- `.github/dependabot.yml` 的目录列表**漏了 `/integrations/fiberv3`** 和全部 `examples/`，所以 fiber v3 落后得最多。补上。
- echo v5 是新的模块路径（`github.com/labstack/echo/v5`），不属于「更新依赖」。要支持的话是新增一个 `integrations/echov5` 模块，
  和 fiber / fiberv3 的做法一致，放到 `core/httpx` 完成之后（那时新增一个框架只需约 100 行适配器）。本计划暂不包含。
- 本表只查了直接依赖。间接依赖的落后情况没有逐个列出，以 `go get -u` 之后的 `go.mod` diff 为准。

---

## 4. P3：安全漏洞清单与修复

严重度按「默认配置或文档推荐用法下，未认证攻击者能做到什么」评定。

### 严重

| 编号 | 位置 | 问题 | 修复 |
|---|---|---|---|
| S1 | `plugins/sso/server/processor.go:112` `doLogin` | `/sso/doLogin` 只读表单里的 `name` 就调用 `mgr.Login(name)`，没有任何凭证校验。挂载了 SSO Server 处理器即等于任意账号登录 | 处理器必须注入 `CredentialChecker`（与 OAuth2 的 `UserCredentialChecker` 同形），未注入时返回 `ErrFeatureNotSupported` |
| S2 | `plugins/sso/server/processor.go:86,102`；`client/processor.go:64` | 客户端发送了 `sign`，但服务端 `checkTicket`、`signout` **从不校验**；任何人可 POST `loginId` 注销任意用户、为任意用户注册 SLO 回调。客户端 `/sso/logout` 是 GET + `loginId` 查询参数，同样可注销任意用户 | 服务端强制验签（`SecretKey` 为空时拒绝启动）；签名加入 `timestamp` + `nonce` 防重放；客户端 logout 只注销**当前会话**的账号 |
| S3 | `plugins/sso/server/template.go:76` | `AllowURL` 为空或 `*` 时放行任意跳转地址，票据会被带到攻击者站点（票据可换登录态）；前缀通配 `https://a.com*` 能匹配 `https://a.com.evil.com`；`checkTicket` 的 `client=*` 可绕过票据与客户端的绑定 | 默认拒绝；解析 URL 后按 scheme + host + 路径段匹配；去掉 `*` 客户端通配；`Clients` 为空时拒绝签发票据 |
| S4 | `integrations/*/plugin.go` 的 `LoginHandler`（gin、chi、echo、fiber、fiberv3、gf、go-zero、hertz、iris 共 9 处） | 导出的「示例」处理器：用户名密码校验是一行 TODO 注释，直接 `Login(req.Username)`。用户照着 README 挂上路由就是无密码登录 | 从库中删除，移到 `examples/`；如保留则必须传入校验函数 |
| S5 | `core/security/refresh_token.go:173-186` | ① 先执行 `oldInfo.AccessToken = newAccessToken`，再用它计算「旧 Token 键」，于是永远读不到旧数据，新 access token **从未写入存储**，刷新后的令牌无法通过 `IsLogin`；② 旧 access token 不作废；③ refresh token 不轮换且每次刷新把 TTL 重置为 30 天，可无限续命；④ 登出、踢人、封禁都不撤销 refresh token | 重写：刷新经由 `auth.login` 走完整登录流水线（含封禁检查），轮换 refresh token 并做重用检测，登出/踢人/封禁时级联撤销 |
| S6 | `stputil/stputil.go:260` `toString` | 只识别 `string/int/int64/uint/uint64`，其余类型（`int32`、`uint32`、自定义字符串类型等）一律返回 `""`。`SetPermissions(int32(1), …)` 会把权限写进 loginID 为空串的会话，`HasPermission(int32(2), …)` 读的是同一个会话，不同账号之间权限串号 | 支持全部整数类型、`~string`、`fmt.Stringer`；其余类型返回 `errs.ErrInvalidLoginID`，布尔类函数返回 `false`；删除手写的整数转字符串，用 `strconv` |

### 高

| 编号 | 位置 | 问题 | 修复 |
|---|---|---|---|
| S7 | `storage/redis/redis.go` `Exists`；`manager.go:547,694,1023`；`security/signature.go:76` | 存储故障时判断方向错误：`Exists` 出错返回 `false`，于是 Redis 抖动时 `IsDisable` 为假（封禁失效）、nonce 检查视为「未使用过」（重放通过）。另外接口注释写的是「键不存在返回 nil」，而 `IsLogin` 只判断 `err != nil`：第三方存储若按注释返回 `(nil, nil)`，**任意 Token 都会被判定为已登录** | 存储 v2 契约（A1）；鉴权路径统一 fail-closed；`getTokenInfo` 不再返回 `(nil, nil)` |
| S8 | `security/nonce.go:86`、`temp_token.go:95`、`signature.go:74`、`oauth2/oauth2.go:232`、`sso/server/template.go:151` | 一次性凭证都是「先读、判断、再写/删」，nonce 只有进程内互斥锁。并发请求或多实例部署下同一 nonce / 临时令牌 / 授权码 / 票据可被消费多次 | 用 `GetDel`（消费）与 `SetNX`（占位）实现 |
| S9 | `security/signature.go:60-103` | `nonce` 为空则跳过防重放；`maxAgeSeconds <= 0` 则跳过时间戳检查；不拒绝未来时间戳；nonce 在验签**之前**就写入（攻击者可提前占用合法 nonce）；nonce TTL 与时间窗口无关联，nonce 过期后窗口内仍可重放；规范化串 `k=v&k=v` 未转义，`{"a":"1&b=2"}` 与 `{"a":"1","b":"2"}` 签名相同 | 时间戳、nonce 改为必填并校验双向偏差；先验签再 `SetNX` 占位；nonce TTL ≥ 窗口；参数值转义后再拼接。旧算法保留为 `SignV1` 仅供对接存量系统 |
| S10 | `core/manager/active_timeout.go:42` | `ActiveTimeout` 配置了也不生效：`CheckActiveTimeout` 在 `IsLogin`、`CheckLogin` 和所有中间件里都没有被调用，空闲会话不会被冻结 | 并入 `IsLogin` / `CheckLogin`；活跃时间的更新走续期调度 |
| S11 | `core/router/router.go:18-44` | 路径鉴权匹配：`/api/**` 按字符串前缀匹配，不看段边界（排除名单里的 `/public/**` 会放行 `/publicadmin`）；不做路径规范化（`//`、`/./`、`..`、尾斜杠、大小写、编码），与各框架实际路由到的处理器可能不一致，可绕过 Include 或误入 Exclude | 匹配前 `path.Clean`，按段匹配；优先使用框架给出的已匹配路由模板 |
| S12 | `manager.go:933`、`terminal.go:9`；各 `LoginHandler` 的 `req.Device` | loginID、device 不校验就拼进键和 `SCAN` 模式：账号 `a` 的模式 `account:a:*` 会匹配到账号 `a:b` 的键，于是对 `a` 的封禁、踢人、登录数淘汰会波及 `a:b`；loginID 为 `*` 时匹配所有账号。`device` 直接来自请求体 | A2 的片段校验 + A4 的显式索引 |
| S13 | `core/oauth2/oauth2.go`、`template.go` | 刷新时旧 refresh token 不删除，可重复使用；授权码被重复使用时不撤销已签发的令牌；`CheckClientCredential` 在客户端密钥为空时接受任意密钥（含 `client_credentials` 模式）；`response_type=token` 隐式模式默认开启；不支持 PKCE；`/revoke` 不认证客户端，任何拿到 Token 字符串的人都能吊销；回调地址白名单的前缀通配与 S3 同病；`IsGrantScope` 在 loginID 为空时返回 `true` | 逐项修复；隐式模式与密码模式默认关闭；公开客户端强制 PKCE（S256） |
| S14 | `core/context/context.go:120`；`errs` 中带 Token 的错误；7 个 integration 的 `writeErrorResponse` | Token 无条件从 URL 查询参数读取（没有配置开关），会进入访问日志与 Referer；`ErrKickedOutWithToken` 等把 Token 写进错误文本；integration 把 `err.Error()` 原样放进响应体的 `error` 字段（含 Redis 键名、内部错误） | 增加 `IsReadQuery` 配置，默认关闭；错误文本不带 Token（放进 `Context` 且日志脱敏）；响应只返回 `code` + `message` |

### 中

| 编号 | 位置 | 问题 | 修复 |
|---|---|---|---|
| S15 | `oauth2.go:226,333`、`template.go:88`、`security/same_token.go:85,91`、`sso/client/processor.go:104` | 密钥、令牌、签名用 `==` / `!=` 比较，存在时序侧信道 | `subtle.ConstantTimeCompare` / `hmac.Equal` |
| S16 | `core/token/token.go:19,134` | `DefaultJWTSecret = "default-secret-key"` 可经 `NewManager` 到达；无最小密钥长度。登录态校验走存储不走验签，所以不直接导致登录绕过，但 `ParseJWT` / `GetLoginIDFromJWT` 的使用者会信任可伪造的声明 | 删除默认密钥；密钥少于 32 字节报配置错误 |
| S17 | `storage/redis/redis.go` `Clear` | `SCAN * + UNLINK`，清空整个 Redis 库而不是本前缀 | 从接口移除；保留的版本必须带前缀 |
| S18 | `core/session/session.go:112,118`；`manager.go:723` | `Session.Set` 不带 TTL 时以 TTL 0 重写整条会话，会话变成永不过期（`AddTrustDeviceID` 就是这样调用的）；`GetSession` 把任何加载错误都当成「不存在」并返回空会话，存储抖动后的下一次写入会覆盖掉原有的权限与角色 | 写回时保留剩余 TTL（`SetKeepTTL`）；只有 `ErrNotFound` 才新建 |
| S19 | `sso/server/template.go:233`、`client/template.go:83` | SLO 回调地址来自请求参数，服务端用 `http.DefaultClient` 发 POST：无超时、跟随重定向、可指向内网地址（SSRF）；每次注销无上限地起 goroutine | 回调地址只接受已注册客户端的白名单；专用 `http.Client`（超时、禁止重定向、拒绝内网地址可配置）；有界并发 |
| S20 | `manager.go:565,608`；`storage/memory/memory.go:118` | 未配置续期池时每次 `IsLogin` 命中条件就 `go renewFunc()`，高并发下 goroutine 无上限；内存存储每次读到过期键都 `go s.Delete(key)` | `internal/renew` 提供默认有界执行器与单飞去重 |
| S21 | `core/utils/crypto.go` | 导出的 `PasswordHash` 是单轮 `SHA256(salt+password)`，不适合存密码；`MD5Hash` / `SHA1Hash`；`AESEncrypt` 是无认证的 CBC（填充预言） | 新增 `HashPassword` / `VerifyPassword`（bcrypt 或 argon2id）与 AES-GCM；旧函数标记 `Deprecated` 并在注释中说明风险 |
| S22 | `core/config/config.go` 默认值；`integrations/gin/context.go:44` | Cookie 默认 `Secure=false`；`SameSite=None` 未强制 `Secure`；gin 适配器的 `SetCookie` 写死 `Lax`，忽略配置 | `Validate` 拒绝 `None` + 非 `Secure`；适配器统一走 `SetCookieWithOptions` |

### 低 / 工程

| 编号 | 问题 | 修复 |
|---|---|---|
| S23 | `LoginByToken(loginID, token)` 忽略 `loginID` 参数，续期的是 Token 实际所属的账号 | 校验二者一致，不一致返回错误 |
| S24 | `IsReadBody` 配置项存在但从未实现 | 实现或删除（建议删除） |
| S25 | CI：golangci-lint 用 `@latest`；`errcheck` 与 `unused` 被关闭（库里有约 60 处 `_ =` 丢弃错误）；没有 `govulncheck`、`gosec`；Actions 按 tag 而非 commit SHA 引用 | 固定版本；逐包打开 `errcheck`；加入 `govulncheck` 与 `gosec` |
| S26 | 搜索接口 `SearchTokenValue` 等扫描全部 Token 键并返回明文 Token；分页在 `start >= len` 时返回第一页而不是空 | 文档标注为管理接口；修正分页；改用 `Scanner` 迭代 |

---

## 5. P2（一）：清除全部 panic

非测试代码共 30 处 `panic`，分三类处理。目标：`grep -rn "panic(" --include="*.go" core stputil storage integrations plugins | grep -v _test.go` 结果为空，并在 golangci-lint 用 `forbidigo` 禁止再引入。

| 类别 | 位置 | 数量 | 处理 |
|---|---|---|---|
| 未初始化 | `stputil/stputil.go`、`stputil/stplogic.go` | 15 显式 + 约 100 处隐式空指针 | 空对象方案（见下） |
| 构建失败 | `core/builder/builder.go:387` | 1 | `Build()` 改为返回 `(*Manager, error)`；`MustBuild` 删除（已确认，在 P1 PR 20 完成） |
| `MustGet` | 11 个 integration 的 `context.go` | 12 | 从 `RequestContext` 接口移除该方法（A6） |
| 注解非法 | `integrations/iris/annotation.go:191,276`、`go-zero/annotation.go:126` | 3 | 构造函数返回 `error`；保留旧签名的版本在请求期返回 500 与 `ErrInvalidConfig` |

**空对象方案**：`stputil` 的全局变量初始值不再是 `nil`，而是一个建立在 `unavailableStorage` 之上的 Manager。

```go
// unavailableStorage is the storage of a Manager that was never initialized.
// Every operation fails with the stored error, so authentication fails closed.
// unavailableStorage 是「未初始化 Manager」使用的存储。
// 所有操作都返回同一个错误，鉴权因此一律按失败处理（fail-closed）。
type unavailableStorage struct{ err error }
```

- 调用 `stputil.Login(...)` 而未 `SetManager`：返回 `errs.ErrNotInitialized`；`IsLogin` 返回 `false`；`HasPermission` 返回 `false`。
- 不需要在 100 多个函数里逐个判空，也不存在漏判的可能。
- 全局变量改为 `atomic.Pointer[StpLogic]`，同时解决 §6 的竞态与未使用的 `sync.Once`。
- 前提：鉴权路径对存储错误 fail-closed，否则空对象会让 `IsDisable` 之类返回「未封禁」。
  这一点由 A1 的迁移步 ⑤ 保证，它在 P1 内完成，所以空对象方案在 P2 开始时已经安全；
  另外用 `storagetest.Faulty` 给每个鉴权入口补一条「存储出错必须拒绝」的用例作为硬性门槛。

监听器里的 `recover`（`core/listener/listener.go:393`）保留：那是隔离用户回调的 panic，不属于库自身 panic。

---

## 6. P2（二）：竞态、未使用声明与其他质量问题

| # | 位置 | 问题 |
|---|---|---|
| Q1 | `stputil/stputil.go:33` | `SetManager` 无锁读写 `globalLogic`；`GetStpLogic` 用了锁而 `SetManager` 没用（A8 的 `atomic.Pointer` 一并解决） |
| Q2 | `stputil/stputil.go:28` | `once sync.Once` 声明后从未使用；还有一行被注释掉的 `globalManager` |
| Q3 | `stputil/stplogic.go` | `GetManager` / `SetManager` 加锁，其余约 100 个方法直接读 `s.manager` |
| Q4 | `core/manager/stp_interface.go:38` | `globalStpInterface` 读写无同步（P1 改为实例字段后消失） |
| Q5 | `core/pool/pool.go:120-137` | `started` 无同步读写；并发 `Stop` 会重复 `close(stopCh)` |
| Q6 | `core/listener/listener.go:320-350` | 持读锁期间写统计字段（数据竞争）；持读锁时调用会再次加读锁的 `IsEventEnabled`，有写者排队时会死锁 |
| Q7 | `stputil/multi.go` | `MultiStpLogic.storage` 字段从未使用 |
| Q8 | `stputil/stplogic.go:371` | `GetRoleList` 调用全局函数而非接收者（生成器替换后消失） |
| Q9 | `core/manager/manager.go:108` | 续期池创建失败的错误被丢弃 |
| Q10 | `core/manager/manager.go:297` | `LoginRememberMe` 淘汰旧登录后不复查上限（与 `Login` 不一致） |
| Q11 | `core/config/config.go` | `RenewInterval` 注释写「毫秒」，实际按秒使用 |
| Q12 | `core/errors.go:300` | `CodePathAuthRequired` 与 `CodeNotLogin` 同为 401、`CodePathNotAllowed` 与 `CodePermissionDenied` 同为 403，放在一个 `switch` 里会编译失败 |
| Q13 | `storage/memory/memory.go` | `NewStorage` 返回接口，调用方拿不到 `Close`，清理协程无法停止；过期时间按秒取整 |
| Q14 | 仓库根 `demo/` | 三个独立的示例文件放在库根目录，应并入 `examples/` |
| Q15 | 全仓 | 约 60 处 `_ =` 丢弃错误：逐处判断，要么处理、要么 `errors.Join` 汇总返回、要么留注释说明为何可以忽略 |

每修一个竞态，补一个在 `-race` 下能复现的测试（并发场景优先用 `testing/synctest`）。

---

## 7. P2（三）：现代化语法

机械替换，行为不变，单独成 PR，不与任何逻辑修改混合。先跑 `go fix ./...`（Go 1.26 起内置 modernize 分析器；
若 CI 仍以 1.25 为最低版本，用独立的 `modernize` 工具），再人工复核。

| 规则 | 现状 | 改为 |
|---|---|---|
| `any` | 277 处 `interface{}` | `any` |
| `slices` / `maps` | 3 个文件用 `sort`；多处手写查找循环、`containsStr` 等辅助函数 | `slices.Sort` / `slices.SortFunc` / `slices.Contains` / `maps.Keys` + `slices.Sorted` |
| 哨兵错误 | `fmt.Errorf("固定文本")` 约 80 处 | `errors.New` |
| `cmp.Or` | `if x != "" { return x }; return 默认值` 形式的回退链 | `cmp.Or(x, 默认值)` |
| `min` / `max` | 手写比较 | 内建函数 |
| `strings.Cut` / `CutPrefix` | `HasPrefix` + 切片 | 对应函数 |
| `for range n` | `for i := 0; i < n; i++` | `for i := range n` |
| 原子类型 | 若干 `bool` 标志位 + 互斥 | `atomic.Bool` / `atomic.Pointer[T]` |
| JSON | `time`、数值、布尔字段上的 `omitempty` | `omitzero` |
| 测试 | `context.Background()`、`for i := 0; i < b.N; i++` | `t.Context()`、`b.Loop()` |
| 日志 | `fmt.Printf` | `log/slog` |
| import 分组 | `builder.go`、`router.go` 等标准库与第三方混排 | 标准库 / 第三方 / 本仓库 三组 |

---

## 8. 贯穿全程的规范

### 8.1 注释：中英双语

所有新增与修改的代码都要有中英文注释，沿用仓库现有格式。

```go
// Kickout forces the session of loginID on device offline and keeps the
// account session, so the client receives a "kicked out" error on its next request.
// Kickout 将 loginID 在指定设备上的会话强制下线，但保留账号会话，
// 客户端下次请求会收到「已被踢下线」错误。
func (m *Manager) Kickout(ctx context.Context, loginID string, device ...string) error
```

- 导出符号：注释以符号名开头，先英文后中文；一行放得下用 `English | 中文`，放不下分两段。
- 注释写**约束与原因**（为什么 fail-closed、为什么必须原子），不复述代码。
- 生成的文件头部带 `// Code generated by genfacade. DO NOT EDIT.`，生成的每个函数同样带双语注释（从 `Manager` 方法的注释复制）。
- 现有只有中文或只有英文的注释，在所在文件被修改时顺手补齐，不单独发「只改注释」的大 PR。

### 8.2 每个 PR 的门槛

- `gofmt`、`go vet`、`golangci-lint`、`go test -race ./...` 全绿；
- 行为变更必须先有失败的测试；安全修复的测试命名 `TestSecurity_<编号>_<描述>`；
- 被修改包的覆盖率不下降，`core/manager`、`core/security`、`core/oauth2`、`plugins/sso` 目标 ≥ 80%；
- 破坏性变更同步写入 `docs/migration/v0.3_zh.md` 与英文版，并更新 `CHANGELOG`；
- 遵守 `docs/engineering/style-variance.md`：不改错误文本与 HTTP 响应约定，除非迁移文档里写明。

### 8.3 发版

| 版本 | 内容 |
|---|---|
| v0.3.0-alpha | P0 + P1 |
| v0.3.0-beta | P2 |
| v0.3.0-rc / v0.3.0 | P3 + 文档 |

发布 v0.3.0 时同步发一份安全公告，列出 S1–S14、S27–S31 影响的版本范围与升级方式；仓库增加 `SECURITY.md` 说明漏洞报告渠道。

---

## 9. 已确认的决策（2026-12-19）

| # | 决策 | 结论 |
|---|---|---|
| 1 | 执行顺序 | 先架构，再修代码（panic、竞态、现代化），最后处理漏洞；不单独发 v0.2.5 |
| 2 | `ctx` 传播 | 方案甲：`Manager` 方法首参加 `ctx` |
| 3 | `Builder.Build()` | 返回 `(*Manager, error)`，删除 `MustBuild` |
| 4 | `adapter.Storage` | 直接升级为 v2，并重做适配模式（A1 的三层结构），以不引入新 Bug 为硬约束 |
| 5 | `LoginHandler` | 9 个 integration 中的示例处理器从库里删除，移到 `examples/` |
| 6 | stputil | 重做（A8） |
| 7 | 依赖 | P0 阶段全部更新到最新（§3.4） |
| 8 | 最低 Go 版本 | 提到 1.26（2026-12-19 决定，以升级 go-redis/echo/fiberv3/iris 到最新并修复 x/net、otel 漏洞） |

仍需在开工后确认的小项，不阻塞启动：

- loginID 的泛型约束会让传 `any` 变量的调用编译失败（A8 末尾）。如果不接受，退路是保留 `any` 入参并在运行时返回 `ErrInvalidLoginID`。
- 是否在 README 先加「SSO 处理器与 `LoginHandler` 不可用于生产」的提示（§0）。

## 10. 安全审查补充（2026-12-19）

`/security-review` 默认审查分支 diff，而当前分支没有代码改动，因此改为按它的方法（独立排查 → 逐条对照源码去误报）
审查现有代码，范围是 §4 没有逐行覆盖的部分：10 个 integration、`core/oauth2/granttype`、`core/manager` 其余文件、`stputil`。
下面 5 条都已对照源码核实，同样尚未写 PoC。

| 编号 | 严重度 | 位置 | 问题 | 修复 | 归入 |
|---|---|---|---|---|---|
| S27 | 高 | `core/manager/manager.go:251,360,1129` | 账号到 Token 的索引是每个 `loginID:device` 一个键，`Login` 直接覆盖。配置 `IsConcurrent=true, IsShare=false`（非默认）时，同一设备第二次登录后，第一个 Token 仍然有效但已不在索引里：`Logout(loginID)`、`Kickout`、`Replaced`、`Disable` 都只能作用到最新的那个，`MaxLoginCount` 也数不到它。`IsLogin` 不检查封禁，所以被封禁账号的旧 Token 可一直使用，自动续期还会不断延长它。另外 `LogoutByToken(旧Token)` 会删掉指向新 Token 的账号键，把新 Token 也变成孤儿 | 终端索引（A4）保存账号的**全部** Token；删除账号键前比较其值是否仍等于被移除的 Token；`IsLogin` / `CheckLogin` 加入封禁检查 | P1 PR 19 + P3 |
| S28 | 中 | `core/manager/manager.go:1117`；`active_timeout.go:25,110`；`safe.go`；`token_session.go` | `getTokenInfo` 会先裁掉 `TokenPrefix`，但 `removeTokenChain` 用**未裁剪**的入参拼键。配置了 `TokenPrefix` 后，业务代码直接把请求头的值传给 `LogoutByToken` / `KickoutByToken` / `ReplacedByToken`，删的是不存在的键，存储错误被丢弃，函数返回成功并触发事件，真实 Token 仍然有效。内置中间件先裁剪再调用，不受影响 | 在每个公开入口统一归一化一次；`removeTokenChain` 不再丢弃存储错误 | P3 |
| S29 | 中 | `core/oauth2/granttype/password.go:32`；`core/oauth2/oauth2.go:321` | OAuth2 的签发与账号状态脱节：密码模式校验完凭证就直接签发，不检查封禁；刷新与校验只看 `oauth2:*` 键；`Disable` / `Kickout` / `Logout` 不会撤销 OAuth2 令牌。被封禁的用户可以继续用密码模式或旧 refresh token 换新令牌 | 密码、刷新、授权三条路径和 `ValidateAccessToken` 注入账号状态检查；按 userID 索引 OAuth2 令牌，`Disable` 时级联撤销 | P3（与 S13 同批） |
| S30 | 中 | `integrations/gin/plugin.go:195`、`hertz/plugin.go:201`、`iris/plugin.go:191`、`go-zero/plugin.go:168` | `LogoutHandler` 调用 `Logout(loginID)` 不带设备，只会删除 `default` 设备上的 Token。用 `device=mobile` 登录后再登出，接口返回成功但请求里的 Token 仍然有效；如果该账号恰好另有一个 `default` 会话，被注销的反而是那个 | 改为 `LogoutByToken(请求中的 Token)` 并清除 Cookie；随 S4 一起把示例处理器移出库 | P3 |
| S31 | 中 | `integrations/kratos/plugin.go:364`；`matcher.go:100` | 多条规则同时匹配时只执行优先级最高的一条，规则不叠加；优先级相同时由不稳定的 `sort.Slice` 决定顺序。「前缀规则只要求登录 + 精确规则要求 admin 角色」这种写法下，角色检查可能不执行。另外正则编译失败被静默替换成永不匹配的规则，默认 `DefaultRequireLogin=false` 时该接口变成无需鉴权 | 执行所有匹配规则的检查器，或用稳定排序加「更具体者优先」并写进文档；正则编译失败返回错误 | P3 |

同批发现的功能性缺陷，并入 §6：

| # | 位置 | 问题 |
|---|---|---|
| Q16 | `core/manager/manager.go:256` | 每次 `Login` 都新建会话并覆盖已存储的会话，之前写入的权限、角色、自定义数据全部丢失 |
| Q17 | `integrations/gf/context.go:16` | `Get` 返回 `v, v.IsNil()`，第二个返回值取反了 |
| Q18 | `integrations/chi/plugin.go:51,75,101,124` | 中间件把 `satoken`、`loginID` 写进适配器后仍把原始 `*http.Request` 传给下一个处理器，下游取不到 |
| Q19 | `integrations/gf/plugin.go:153,199` | 权限或角色列表为空时直接放行，且不检查登录；只有挂在 `HandlerAuthMiddleware` 之后才安全，需在文档与代码中明确 |
| Q20 | 各 integration 的注解函数 | 注解走 `stputil.GetManager()`（全局），`Plugin` 方法走 `p.manager`；多账号体系下注解校验用错 Manager |
| Q21 | `core/oauth2/granttype/client_credentials.go:33` | 客户端模式签发的令牌 `UserID = clientID` 且带 refresh token，没有主体类型标记，资源服务器无法区分客户端与同名用户 |
| Q22 | `core/oauth2/processor.go:273` | `doConfirm` 接受 GET 参数，对任意 `client_id` / `scope` 保存授权同意，不校验签约范围，也没有 CSRF 绑定 |

审查确认没有问题的部分：10 个 integration 的 `AuthMiddleware` / `PermissionRequired` / `RoleRequired` 都是先查登录再查权限，
失败分支都会中止请求链；被踢下线或被顶号的 Token 无法通过续期、`LoginByToken`、Token-Session 等途径复活；
封禁等级的比较方向正确；`matchPermission` 没有过度匹配；banner 与监听器不会打印密钥或 Token。

## 11. P0 执行记录（2026-12-19，分支 `refactor/v0.3`）

P0 已完成，以下是执行中与计划不一致或新发现的事项。

**依赖更新的实际结果。** 初次运行时四个依赖的最新版与「最低 Go 保持 1.25」冲突，临时固定在旧版本。
2026-12-19 决定最低版本提到 Go 1.26 后，全部升到最新：

| 依赖 | P0 临时版本 | 最终版本 | 说明 |
|---|---|---|---|
| `redis/go-redis/v9` | v9.22.0 | v9.24.1 | 已升 |
| `labstack/echo/v4` | v4.16.0 | v4.16.6 | 已升 |
| `gofiber/fiber/v3` | v3.5.0 | v3.8.0 | 已升 |
| `kataras/iris/v12` | v12.2.11 | v12.2.12 | 已升 |

其余依赖按 §3.4 升到最新。`examples/kratos/kratos-example` 的 grpc 依赖同样要求 Go 1.26，待后续处理。
间接依赖只随直接依赖按需上移，没有执行 `go get -u`：后者会把 `golang.org/x/sync` 等拉到要求 Go 1.26 的版本。

**govulncheck 结果。** core、stputil、storage、sso、chi、fiber、fiberv3、hertz、iris、kratos 无已知漏洞
（fiber、fiberv3、iris 的 brotli GO-2026-6888 已通过升到 v1.2.7 修复）。仍然存在的：

| 模块 | 漏洞 | 所在依赖 | 修复版本 | 状态 |
|---|---|---|---|---|
| echo、gin、go-zero | GO-2026-6603、6611、6612、6617（HTTP/2 服务端拒绝服务） | `golang.org/x/net` | v0.60.0 | 修复版要求 Go 1.26，未升 |
| gf、go-zero | GO-2026-6974、6975 | `go.opentelemetry.io/otel` | v1.47.0 | 修复版要求 Go 1.26，未升 |

这几条都在间接依赖里，库的 `go.mod` 只规定最低版本，使用者可以在自己的项目里把它们升上去。
最低版本提到 Go 1.26 后（2026-12-19 决定），echo 升到 v4.16.6（golang.org/x/net v0.60.0）、fiberv3 升到 v3.8.0（x/net v0.65.0），
相关漏洞修复版已涵盖。**CI 的 govulncheck 任务已改为阻断**。

**新发现的缺陷**（并入 §6）：

| # | 位置 | 问题 | 状态 |
|---|---|---|---|
| Q23 | `storage/memory/memory.go` `Get` / `Exists` / `TTL` | 释放读锁后才读条目字段，而 `SetKeepTTL`、`Expire` 会原地修改条目；`IsLogin` 触发的异步续期会撞上，`core/manager` 的测试在 `-race` 下失败（与依赖无关，基线上即可复现） | **已修复**，附回归测试 |
| Q24 | `core/manager/manager.go:706`、`safe.go:64` | `GetDisableTime`、`GetSafeTime` 用 `int64(ttl.Seconds())` 换算。内存驱动的哨兵值是 -1 秒 / -2 秒，Redis 驱动返回的是 -1 纳秒 / -2 纳秒，换算后都是 0。于是在 Redis 上，永久封禁与未封禁都返回 0，而不是 -1 与 -2 | 待 A1 统一 TTL 语义时修复 |
| Q25 | `core/manager/manager.go:197` | `IsConcurrent=false` 时，再次登录把旧 Token 标记为 `KICK_OUT` 而不是 `BE_REPLACED`，客户端无法区分「被管理员踢下线」与「在别处登录」（Java 版此处是「被顶下线」） | 待确认是否改 |
| Q26 | `core/builder/builder.go` `Validate` | Builder 不校验 `Timeout`，`Timeout(-2)` 能通过；`Config.Validate` 会拒绝 | 随 A10 消失 |
| Q27 | `storage/redis/redis_test.go` | redis 驱动原先没有任何有效测试（唯一的用例被整段注释掉） | 已接入一致性套件 |

**两个驱动目前的四处行为差异**（由 `storagetest.Quirks` 显式声明并断言，A1 步 ④ 逐条消除）：

| 行为 | memory | redis |
|---|---|---|
| `Expire` 作用于不存在的键 | 返回错误 | 返回 nil |
| `Expire(key, 0)` | 改为永不过期 | 删除该键 |
| `TTL` 作用于不存在的键 | `-2s` + 错误 | `-2ns` + nil |
| `TTL` 的哨兵值单位 | 秒 | 纳秒 |

核心代码里所有 `Expire` 调用都先判断了时长大于 0，所以第二条目前不会触发；第三、四条就是 Q24 的成因。

**测试护栏现状。** `core/manager` 覆盖率 29.6% → 46.8%，`core/builder` 0% → 46.0%。
特征测试中标有 `KNOWN DEFECT` 的用例固定的是错误行为（Q16、S7、空前缀、Builder 丢配置等），修复时必须同步修改对应用例。
`stputil` 的导出面快照在 `stputil/testdata/exported_api.golden`（236 行）。

**未做的部分。** `core/oauth2` 与 `plugins/sso` 的特征测试没有写：它们现有的值是结构体指针，
要到 A1 步 ③ 改存 JSON 时才有稳定的格式可以固定，届时与迁移 PR 一起补。
Actions 仍按 tag 引用，未改为 commit SHA（S25）。

## 12. 尚未覆盖的范围

- 各 integration 的 `export.go` 只看了函数签名；`context.go` 只看了取 Token 的方法，没看写 Cookie 与取客户端 IP 的部分。
- `core/listener/listener.go` 只做了锁与日志方面的检查；`core/oauth2/scope` 未读。
- 各框架的路径规范化行为（例如 fiber 的 `c.Path()` 与实际匹配到的路由是否一致）没有做动态测试，属于 S11 的延伸。
- `examples/` 未审阅，只统计了 `Build()` 调用点。
- 未运行 `govulncheck`，依赖层面的已知漏洞情况未知。
- 所有 S 条目未做 PoC；S5 的「新令牌未写入」与 S7 的「第三方存储导致任意 Token 通过」建议最先用测试坐实。
