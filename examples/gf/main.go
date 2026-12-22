package main

import (
	"log"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
	sagf "github.com/sa-tokens/sa-token-go/integrations/gf"
	"github.com/sa-tokens/sa-token-go/storage/memory"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
)

func main() {
	// 初始化管理器 | Initialize manager
	manager, err := core.NewBuilder().
		Storage(memory.NewStorage()).
		Build()
	if err != nil {
		log.Fatalf("build manager: %v", err)
	}

	// 创建 GoFrame 插件 | Create GoFrame plugin
	plugin := sagf.NewPlugin(manager)
	s := g.Server()

	s.BindHandler("/", func(r *ghttp.Request) {
		r.Response.Writef(
			"Hello %s! Your Age is %d",
			r.Get("name", "unknown").String(),
			r.Get("age").Int(),
		)
	})
	// 公开路由
	s.BindHandler("/public", func(r *ghttp.Request) {
		r.Response.WriteStatusExit(
			http.StatusOK,
			g.Map{
				"message": "公开访问",
			},
		)
	})
	s.BindHandler("/login", loginHandler(manager))
	// 受保护路由：先做 token 拦截，再做鉴权
	protected := s.Group("/api").Middleware(plugin.TokenInterceptor(), plugin.AuthMiddleware())

	{
		protected.GET("/token", func(r *ghttp.Request) {
			r.Response.WriteStatusExit(
				http.StatusOK,
				g.Map{
					"tokenFromCtx": sagf.GetTokenFromCtx(r),
				},
			)
		})
		protected.GET("/user", plugin.UserInfoHandler)
	}

	s.SetPort(8000)
	s.Run()
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(manager *core.Manager) ghttp.HandlerFunc {
	return func(r *ghttp.Request) {
		username := r.Get("username").String()
		if username == "" {
			r.Response.WriteStatusExit(http.StatusBadRequest, g.Map{"message": "invalid request"})
		}
		token, err := manager.Login(r.Context(), username)
		if err != nil {
			r.Response.WriteStatusExit(http.StatusInternalServerError, g.Map{"message": "login failed"})
		}
		r.Response.WriteStatusExit(http.StatusOK, g.Map{"token": token})
	}
}
