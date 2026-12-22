package main

import (
	"log"

	"github.com/gin-gonic/gin"
	"github.com/sa-tokens/sa-token-go/core"
	sagin "github.com/sa-tokens/sa-token-go/integrations/gin"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

func main() {
	// 初始化管理器 | Initialize manager
	manager, err := core.NewBuilder().
		Storage(memory.NewStorage()).
		TokenName("token").
		Timeout(7200).
		IsPrintBanner(true).
		Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}
	stputil.SetManager(manager)

	// 创建 Gin 插件 | Create Gin plugin
	plugin := sagin.NewPlugin(manager)

	// 创建路由 | Create router
	r := gin.Default()

	// 登录接口 | Login endpoint
	r.POST("/login", func(c *gin.Context) {
		userID := c.PostForm("user_id")
		if userID == "" {
			c.JSON(400, gin.H{"error": "user_id is required"})
			return
		}

		// 使用 stputil 全局函数登录 | Login via stputil global function
		token, err := stputil.Login(userID)
		if err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}

		c.JSON(200, gin.H{
			"message": "登录成功",
			"token":   token,
		})
	})

	// 登出接口 | Logout endpoint
	r.POST("/logout", func(c *gin.Context) {
		// 优先走拦截器缓存的归一化 token；无拦截器时自行读请求
		token := sagin.GetTokenFromCtx(c)
		if token == "" {
			saCtx := core.NewContext(sagin.NewGinContext(c), manager)
			token = saCtx.GetTokenValue()
		}
		if token == "" {
			c.JSON(400, gin.H{"error": "token is required"})
			return
		}

		// 使用 stputil 全局函数登出 | Logout via stputil global function
		if err := stputil.LogoutByToken(token); err != nil {
			c.JSON(500, gin.H{"error": err.Error()})
			return
		}

		c.JSON(200, gin.H{"message": "登出成功"})
	})

	// 检查登录状态 | Check login status
	r.GET("/check", func(c *gin.Context) {
		token := sagin.GetTokenFromCtx(c)
		if token == "" {
			saCtx := core.NewContext(sagin.NewGinContext(c), manager)
			token = saCtx.GetTokenValue()
		}
		if token == "" {
			c.JSON(400, gin.H{"error": "token is required"})
			return
		}

		// 检查登录状态 | Check login status
		isLogin := stputil.IsLogin(token)
		if !isLogin {
			c.JSON(401, gin.H{"error": "未登录"})
			return
		}

		// 获取登录ID | Get login ID
		loginID, _ := stputil.GetLoginID(token)

		c.JSON(200, gin.H{
			"message":  "已登录",
			"login_id": loginID,
		})
	})

	// 受保护的路由组 | Protected route group
	protected := r.Group("/api")
	// 先提取 token，再做鉴权，示例展示 TokenInterceptor 的标准接法
	protected.Use(plugin.TokenInterceptor(), plugin.AuthMiddleware())
	{
		// 用户信息 | User info
		protected.GET("/user", func(c *gin.Context) {
			// 从 TokenInterceptor 读取解析后的 token，避免业务自行拼接读取逻辑
			token := sagin.GetTokenFromCtx(c)
			loginID, _ := stputil.GetLoginID(token)

			c.JSON(200, gin.H{
				"user_id": loginID,
				"name":    "User " + loginID,
			})
		})

		// 踢人下线 | Kickout user
		protected.POST("/kickout/:user_id", func(c *gin.Context) {
			userID := c.Param("user_id")

			// 踢用户下线 | Kickout user
			if err := stputil.Kickout(userID); err != nil {
				c.JSON(500, gin.H{"error": err.Error()})
				return
			}

			c.JSON(200, gin.H{"message": "踢人成功"})
		})
	}

	// 启动服务器 | Start server
	log.Println("服务器启动在端口: 8080")
	log.Println("示例: curl -X POST http://localhost:8080/login -d 'user_id=1000'")
	if err := r.Run(":8080"); err != nil {
		log.Fatal("服务器启动失败:", err)
	}
}
