module github.com/sa-tokens/sa-token-go/examples/fiberv3-example

go 1.26.0

require (
	github.com/gofiber/fiber/v3 v3.8.0
	github.com/sa-tokens/sa-token-go/core v0.3.0
	github.com/sa-tokens/sa-token-go/integrations/fiberv3 v0.3.0
	github.com/sa-tokens/sa-token-go/storage/memory v0.3.0
	github.com/sa-tokens/sa-token-go/stputil v0.3.0
)

require (
	github.com/gofiber/schema v1.11.2 // indirect
	github.com/gofiber/utils/v2 v2.6.6 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/mattn/go-colorable v0.1.16 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/molecule-man/go-brrr v1.3.2-0.20261101111244-7f3bd1ff320b // indirect
	github.com/panjf2000/ants/v2 v2.12.1 // indirect
	github.com/philhofer/fwd v1.2.1 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/valyala/fasthttp v1.83.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

// 本地 workspace 开发：fiberv3 尚未发布到代理时用 replace 指向仓库内模块
replace (
	github.com/sa-tokens/sa-token-go/core => ../../../core
	github.com/sa-tokens/sa-token-go/integrations/fiberv3 => ../../../integrations/fiberv3
	github.com/sa-tokens/sa-token-go/storage/memory => ../../../storage/memory
	github.com/sa-tokens/sa-token-go/stputil => ../../../stputil
)
