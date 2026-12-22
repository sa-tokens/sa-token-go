package gin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	ginfw "github.com/gin-gonic/gin"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// The handler behind AuthMiddleware reads the caller from the request context.
// AuthMiddleware 之后的处理器可以从请求 context 中取得调用方。
func TestAuthMiddlewareRecordsLoginID(t *testing.T) {
	ginfw.SetMode(ginfw.TestMode)
	mgr := manager.NewManager(memory.NewStorage(), config.DefaultConfig())
	t.Cleanup(mgr.CloseManager)
	token, err := mgr.Login(t.Context(), "1000")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	var got string
	router := ginfw.New()
	router.GET("/me", NewPlugin(mgr).AuthMiddleware(), func(c *ginfw.Context) {
		got, _ = stputil.FromContext(c.Request.Context())
	})

	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set(mgr.GetTokenName(), token)
	router.ServeHTTP(httptest.NewRecorder(), req)

	if got != "1000" {
		t.Fatalf("FromContext() = %q, want %q", got, "1000")
	}
}
