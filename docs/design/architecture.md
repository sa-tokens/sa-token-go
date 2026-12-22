English | [中文文档](architecture_zh.md)

# Architecture (v0.3)

## Layers

```
application code
  │
  ├── integrations/<framework>  request adapter + middleware (10 frameworks)
  │      │
  │      └── core/httpx         framework-neutral decisions and error-to-HTTP mapping
  │
  ├── stputil                   package-level facade (generated delegations)
  │
  └── core/manager.Manager      public facade: wiring and delegation only
         │
         ├── core/internal/auth      login, renewal, revocation, terminal index
         ├── core/internal/authz     permission and role matching
         ├── core/internal/disable   account and tiered bans
         ├── core/internal/renew     asynchronous renewal scheduling
         └── core/security · core/oauth2 · core/session
                    │
                 core/store          key layout and storage semantics
                    │
                 adapter.Storage     driver interface (memory, redis, your own)
```

Dependencies point downwards only. `core` depends on no web framework and no
concrete storage; `plugins` and `integrations` are separate modules and cannot
import `core/internal/*`.

## Construction and shutdown

```go
mgr, err := core.New(storage,
    core.WithConfig(cfg),
    core.WithLogger(slog.Default()),
)
if err != nil {
    return err // an invalid configuration surfaces here, not at run time
}
defer mgr.Close(context.Background())
```

`core.NewBuilder()...Build()` returns `(*Manager, error)`. The library prints
nothing by default; it logs only to the `*slog.Logger` you pass.

## Storage

A driver implements `adapter.Storage`: values are strings, every method takes a
`context.Context` first, and a missing key yields `adapter.ErrNotFound`. `SetNX`
and `GetDel` must be atomic, one-time credentials rely on them.

```go
Get / Set / SetNX / SetKeepTTL / GetDel / Delete / Exists / Expire / TTL / Scan / Ping
```

A driver with sets may also implement `adapter.SetStore` (`SAdd`, `SRem`,
`SMembers`), which the account terminal index uses; without it the library falls
back to scanning. Verify a new driver with `core/adapter/storagetest`.

Drivers written for the v0.2 interface are wrapped with `adapter.FromLegacy`.

## Key layout

All keys come from `core/internal/keys`; the default prefix is `satoken:`.

| Key | Content |
|---|---|
| `satoken:token:<token>` | TokenInfo (JSON), or a revocation marker |
| `satoken:account:<loginID>:<device>` | the current token of that device |
| `satoken:terminal:<loginID>` | set of the account's online tokens |
| `satoken:session:<loginID>` | Account-Session |
| `satoken:disable:<loginID>` | ban marker |

## Main flows

**Login**: validate identifiers → check bans → apply concurrency and login-count
limits → write the token record → add it to the terminal index → write the
account key → create the session.

**Validation**: read the token record → check revocation and active timeout →
renew asynchronously when due (independent of request cancellation).

**Revocation** (logout, kickout, replaced): rewrite or delete the token record →
delete the account key if it still points at the token → remove it from the
index. A storage error at any step is returned to the caller.

## Context and cancellation

Every method that reaches the storage takes `ctx` first. Reads stop when `ctx` is
cancelled; an operation that writes several keys runs to completion once started.

## HTTP layer

A framework adapter only implements `adapter.RequestContext` and writes the
response. `core/httpx` decides and returns a `Decision` (allow, HTTP status,
code, message, login id). Details of 5xx errors are not echoed to clients. After
a request is allowed the middleware records the login id in the request `ctx`;
read it with `stputil.FromContext(ctx)`.

## stputil and code generation

Only instance management, the account-system registry and a few composed calls
are handwritten. `stputil/internal/genfacade` generates the rest from the methods
of `Manager`, including each framework's `zz_generated_export.go`. After changing
`Manager` run:

```bash
cd stputil && go generate ./...
```

CI checks that the result is committed. A new exported `Manager` method needs an
English and Chinese comment, otherwise the generator fails.

## Errors

Sentinel errors are defined once in `core/errs` and aliased elsewhere, so
`errors.Is` works at every layer. Library code does not panic.

## Next

- [Auto-renewal design](auto-renew.md)
- [Modular design](modular.md)
- [Upgrading from v0.2](../migration/v0.3.md)
