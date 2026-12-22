package main

import (
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/sa-tokens/sa-token-go/core"
	safiber "github.com/sa-tokens/sa-token-go/integrations/fiber"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

func main() {
	// 初始化管理器 | Initialize manager
	manager, err := core.NewBuilder().
		Storage(memory.NewStorage()).
		TokenName("Authorization").
		Timeout(7200). // 2小时 | 2 hours
		Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}

	// 创建Fiber插件
	plugin := safiber.NewPlugin(manager)

	// 创建Fiber应用
	app := fiber.New()
	app.Use(logger.New())
	app.Use(recover.New())

	// 公开路由
	app.Post("/login", loginHandler(manager))
	app.Get("/public", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"message": "公开访问",
		})
	})

	// 受保护路由
	api := app.Group("/api")
	// 先执行 TokenInterceptor，再执行 AuthMiddleware，避免业务层重复写 token 提取逻辑
	api.Use(plugin.TokenInterceptor())
	api.Use(plugin.AuthMiddleware())
	{
		api.Get("/token", func(c *fiber.Ctx) error {
			return c.JSON(fiber.Map{
				"tokenFromCtx": safiber.GetTokenFromCtx(c),
			})
		})
		api.Get("/user/info", func(c *fiber.Ctx) error {
			saCtx, _ := safiber.GetSaToken(c)
			loginID, _ := saCtx.GetLoginID()
			permissions, _ := manager.GetPermissions(c.UserContext(), loginID)
			roles, _ := manager.GetRoles(c.UserContext(), loginID)

			return c.JSON(fiber.Map{
				"code":    200,
				"message": "success",
				"data": fiber.Map{
					"loginId":     loginID,
					"permissions": permissions,
					"roles":       roles,
				},
			})
		})
	}

	// 启动服务器
	log.Println("服务器启动在端口: 8080")
	if err := app.Listen(":8080"); err != nil {
		log.Fatal("服务器启动失败:", err)
	}
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(manager *core.Manager) fiber.Handler {
	return func(c *fiber.Ctx) error {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := c.BodyParser(&req); err != nil || req.Username == "" {
			return c.Status(400).JSON(fiber.Map{"message": "invalid request"})
		}
		token, err := manager.Login(c.UserContext(), req.Username)
		if err != nil {
			return c.Status(500).JSON(fiber.Map{"message": "login failed"})
		}
		return c.JSON(fiber.Map{"token": token})
	}
}
