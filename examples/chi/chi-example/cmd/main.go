package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/sa-tokens/sa-token-go/core"
	sachi "github.com/sa-tokens/sa-token-go/integrations/chi"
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

	// 创建Chi插件
	plugin := sachi.NewPlugin(manager)

	// 创建路由
	r := chi.NewRouter()
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	// 公开路由
	r.Post("/login", loginHandler(manager))
	r.Get("/public", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"message": "公开访问",
		})
	})

	// 受保护路由
	r.Group(func(r chi.Router) {
		// 推荐中间件顺序：先提取 token，再鉴权
		r.Use(plugin.TokenInterceptor())
		r.Use(plugin.AuthMiddleware())
		r.Get("/api/token", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"tokenFromCtx": sachi.GetTokenFromCtx(r),
			})
		})
		r.Get("/api/user/info", func(w http.ResponseWriter, r *http.Request) {
			saCtx, _ := sachi.GetSaToken(r)
			loginID, _ := saCtx.GetLoginID()
			permissions, _ := manager.GetPermissions(r.Context(), loginID)
			roles, _ := manager.GetRoles(r.Context(), loginID)

			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]interface{}{
				"code":    200,
				"message": "success",
				"data": map[string]interface{}{
					"loginId":     loginID,
					"permissions": permissions,
					"roles":       roles,
				},
			})
		})
	})

	// 启动服务器
	log.Println("服务器启动在端口: 8080")
	if err := http.ListenAndServe(":8080", r); err != nil {
		log.Fatal("服务器启动失败:", err)
	}
}

// loginHandler shows where a login endpoint goes. Verify the password with your
// user service before calling Login.
// loginHandler 演示登录接口的写法：调用 Login 之前必须由你的用户服务校验密码。
func loginHandler(manager *core.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		token, err := manager.Login(r.Context(), req.Username)
		if err != nil {
			http.Error(w, "login failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{"token": token}); err != nil {
			log.Printf("write login response: %v", err)
		}
	}
}
