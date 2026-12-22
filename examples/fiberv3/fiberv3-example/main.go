package main

import (
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/log"
	"github.com/sa-tokens/sa-token-go/core"
	safiberv3 "github.com/sa-tokens/sa-token-go/integrations/fiberv3"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

func init() {
	// One-line init with in-memory storage for the demo | 一行初始化；示例环境使用内存存储
	mgr, err := core.NewBuilder().
		Storage(memory.NewStorage()).
		TokenName("Authorization").
		Timeout(86400).
		TokenStyle(core.TokenStyleRandom64).
		IsPrintBanner(true).
		AutoRenew(true).
		Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}
	stputil.SetManager(mgr)
}

func main() {
	plugin := safiberv3.NewPlugin(stputil.GetManager())
	app := fiber.New()

	api := app.Group("/api")
	// Parse token into Locals only (no login check) | 仅解析 Token 写入上下文，不做登录校验
	api.Use(plugin.TokenInterceptor())

	// DEMO ONLY: the password is not verified — implement real auth in production.
	// 登录仅作演示：不校验密码，生产必须自行校验。
	api.Post("/user/login", loginHandler)

	api.Get("/user/profile", plugin.AuthMiddleware(), func(c fiber.Ctx) error {
		if saCtx, ok := safiberv3.GetSaToken(c); ok {
			log.Debug(saCtx.GetTokenValue())
		}
		return c.SendString("Hello, World!")
	})

	// Fiber c.Path() is the full path; Exclude must be /api/user/login, not /user/login.
	// Fiber c.Path() 含完整路径；Exclude 必须写 /api/user/login 而非 /user/login。
	api.Use(plugin.PathAuthMiddleware(&core.PathAuthConfig{
		Include: []string{"/**"},
		Exclude: []string{"/api/user/login"},
	}))

	log.Fatal(app.Listen(":3000"))
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(c fiber.Ctx) error {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.Bind().Body(&req); err != nil || req.Username == "" {
		return c.Status(400).JSON(fiber.Map{"message": "invalid request"})
	}
	token, err := stputil.WithContext(c.Context()).Login(req.Username)
	if err != nil {
		return c.Status(500).JSON(fiber.Map{"message": "login failed"})
	}
	return c.JSON(fiber.Map{"token": token})
}
