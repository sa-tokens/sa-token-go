package main

import (
	"log"

	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"github.com/sa-tokens/sa-token-go/core"
	saecho "github.com/sa-tokens/sa-token-go/integrations/echo"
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

	// 创建Echo插件
	plugin := saecho.NewPlugin(manager)

	// 创建Echo实例
	e := echo.New()
	e.Use(middleware.Logger())
	e.Use(middleware.Recover())

	// 公开路由
	e.POST("/login", loginHandler(manager))
	e.GET("/public", func(c echo.Context) error {
		return c.JSON(200, map[string]interface{}{
			"message": "公开访问",
		})
	})

	// 受保护路由
	api := e.Group("/api")
	// 推荐链路：TokenInterceptor 统一取 token（Header/Cookie/Query）+ AuthMiddleware 校验登录
	api.Use(plugin.TokenInterceptor())
	api.Use(plugin.AuthMiddleware())
	{
		api.GET("/token", func(c echo.Context) error {
			return c.JSON(200, map[string]interface{}{
				"tokenFromCtx": saecho.GetTokenFromCtx(c),
			})
		})
		api.GET("/user/info", func(c echo.Context) error {
			saCtx, _ := saecho.GetSaToken(c)
			loginID, _ := saCtx.GetLoginID()
			permissions, _ := manager.GetPermissions(c.Request().Context(), loginID)
			roles, _ := manager.GetRoles(c.Request().Context(), loginID)

			return c.JSON(200, map[string]interface{}{
				"code":    200,
				"message": "success",
				"data": map[string]interface{}{
					"loginId":     loginID,
					"permissions": permissions,
					"roles":       roles,
				},
			})
		})
	}

	// 启动服务器
	log.Println("服务器启动在端口: 8080")
	if err := e.Start(":8080"); err != nil {
		log.Fatal("服务器启动失败:", err)
	}
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(manager *core.Manager) echo.HandlerFunc {
	return func(c echo.Context) error {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := c.Bind(&req); err != nil || req.Username == "" {
			return c.JSON(400, map[string]string{"message": "invalid request"})
		}
		token, err := manager.Login(c.Request().Context(), req.Username)
		if err != nil {
			return c.JSON(500, map[string]string{"message": "login failed"})
		}
		return c.JSON(200, map[string]string{"token": token})
	}
}
