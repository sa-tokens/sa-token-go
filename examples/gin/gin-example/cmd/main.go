package main

import (
	"log"

	"github.com/gin-gonic/gin"
	"github.com/sa-tokens/sa-token-go/core"
	sagin "github.com/sa-tokens/sa-token-go/integrations/gin"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/spf13/viper"
)

func main() {
	// 加载配置
	viper.SetConfigFile("configs/config.yaml")
	if err := viper.ReadInConfig(); err != nil {
		log.Printf("Warning: No config file found, using defaults: %v", err)
	}

	// 初始化存储
	storage := memory.NewStorage()

	// 初始化管理器 | Initialize manager
	b := core.NewBuilder().Storage(storage)
	if viper.IsSet("token.timeout") {
		b = b.Timeout(viper.GetInt64("token.timeout"))
	}
	if viper.IsSet("token.active_timeout") {
		b = b.ActiveTimeout(viper.GetInt64("token.active_timeout"))
	}
	manager, err := b.Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}

	// 创建 Gin 插件
	plugin := sagin.NewPlugin(manager)

	// 设置路由
	r := gin.Default()

	// 公开路由
	r.POST("/login", loginHandler(manager))
	r.GET("/public", func(c *gin.Context) {
		c.JSON(200, gin.H{"message": "公开访问"})
	})

	// 受保护路由
	protected := r.Group("/api")
	// 先做 Token 拦截，再做登录校验：便于后续业务直接读取解析后的 token
	protected.Use(plugin.TokenInterceptor(), plugin.AuthMiddleware())
	{
		protected.GET("/token", func(c *gin.Context) {
			c.JSON(200, gin.H{"tokenFromCtx": sagin.GetTokenFromCtx(c)})
		})
		protected.GET("/user", plugin.UserInfoHandler)
		protected.GET("/admin", plugin.PermissionRequired("admin:*"), func(c *gin.Context) {
			c.JSON(200, gin.H{"message": "admin ok"})
		})
	}

	// 启动服务器
	port := "8080"
	if viper.IsSet("server.port") {
		port = viper.GetString("server.port")
	}

	log.Printf("服务器启动在端口: %s", port)
	if err := r.Run(":" + port); err != nil {
		log.Fatal("服务器启动失败:", err)
	}
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(manager *core.Manager) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := c.ShouldBindJSON(&req); err != nil || req.Username == "" {
			c.JSON(400, gin.H{"message": "invalid request"})
			return
		}
		token, err := manager.Login(c.Request.Context(), req.Username)
		if err != nil {
			c.JSON(500, gin.H{"message": "login failed"})
			return
		}
		c.JSON(200, gin.H{"token": token})
	}
}
