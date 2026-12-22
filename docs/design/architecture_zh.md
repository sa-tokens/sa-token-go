[English](architecture.md) | 中文文档

# 架构设计（v0.3）

## 分层

```
应用代码
  │
  ├── integrations/<框架>      请求适配 + 中间件（10 个框架）
  │      │
  │      └── core/httpx        与框架无关的鉴权判定、错误到 HTTP 的映射
  │
  ├── stputil                  包级门面（生成的转发代码）
  │
  └── core/manager.Manager     对外门面：只做装配与委托
         │
         ├── core/internal/auth      登录、续期、撤销、账号终端索引
         ├── core/internal/authz     权限与角色匹配
         ├── core/internal/disable   账号与分级封禁
         ├── core/internal/renew     异步续期调度
         └── core/security · core/oauth2 · core/session
                    │
                 core/store          键布局与存储语义
                    │
                 adapter.Storage     驱动接口（memory、redis、自定义）
```

依赖只能自上而下。`core` 不依赖任何 Web 框架和具体存储实现；
`plugins` 与 `integrations` 是独立模块，不能导入 `core/internal/*`。

## 实例的构造与关闭

```go
mgr, err := core.New(storage,
    core.WithConfig(cfg),
    core.WithLogger(slog.Default()),
)
if err != nil {
    return err // 配置无效时在这里发现，而不是运行中
}
defer mgr.Close(context.Background())
```

`core.NewBuilder()...Build()` 返回 `(*Manager, error)`。库默认不打印任何内容，日志只写到传入的 `*slog.Logger`。

## 存储

驱动实现 `adapter.Storage`：值只用 `string`，每个方法首参是 `context.Context`，
缺失的键返回 `adapter.ErrNotFound`。`SetNX`、`GetDel` 必须是原子的，一次性凭证依赖它们。

```go
Get / Set / SetNX / SetKeepTTL / GetDel / Delete / Exists / Expire / TTL / Scan / Ping
```

支持集合操作的驱动可以另外实现 `adapter.SetStore`（`SAdd`、`SRem`、`SMembers`），
账号终端索引会使用它；不支持时退回扫描。新驱动请用 `core/adapter/storagetest` 做一致性验证。

只实现了 v0.2 接口的驱动用 `adapter.FromLegacy` 包装。

## 键布局

所有键都由 `core/internal/keys` 生成，默认前缀 `satoken:`。

| 键 | 内容 |
|---|---|
| `satoken:token:<token>` | TokenInfo（JSON），或撤销状态标记 |
| `satoken:account:<loginID>:<device>` | 该设备当前的 Token |
| `satoken:terminal:<loginID>` | 该账号在线 Token 的集合 |
| `satoken:session:<loginID>` | Account-Session |
| `satoken:disable:<loginID>` | 封禁标记 |

## 主要流程

**登录**：校验标识 → 检查封禁 → 处理并发登录与登录数上限 → 写 Token 记录 → 加入终端索引 → 写账号键 → 建立 Session。

**校验**：读 Token 记录 → 判断撤销状态与活跃超时 → 满足条件时异步续期（不受请求取消影响）。

**撤销**（登出、踢下线、顶号）：改写或删除 Token 记录 → 账号键仍指向该 Token 时删除 → 移出终端索引。
任何一步的存储错误都会返回给调用方。

## context 与取消

所有访问存储的方法首参为 `ctx`。读取随 `ctx` 取消而停止；需要写多个键的操作一旦开始就执行到底。

## HTTP 层

框架适配器只负责实现 `adapter.RequestContext`、写响应。判定由 `core/httpx` 完成，返回 `Decision`
（是否放行、HTTP 状态、业务码、消息、登录 ID）。5xx 错误不向客户端回显细节。
放行后中间件把登录 ID 写入请求 `ctx`，业务代码用 `stputil.FromContext(ctx)` 读取。

## stputil 与代码生成

手写部分只有实例管理、账号体系注册表和少量组合调用；其余由
`stputil/internal/genfacade` 从 `Manager` 的方法生成（含各框架的 `zz_generated_export.go`）。
修改 `Manager` 后执行：

```bash
cd stputil && go generate ./...
```

CI 会检查生成结果是否已提交。新增的 `Manager` 导出方法必须带中英双语注释，否则生成器报错。

## 错误

哨兵错误只在 `core/errs` 定义，其他包以别名引用，因此 `errors.Is` 在任意一层都成立。库代码不 `panic`。

## 下一步

- [自动续签设计](auto-renew_zh.md)
- [模块化设计](modular_zh.md)
- [从 v0.2 升级](../migration/v0.3_zh.md)
