package chi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// Values the middleware sets reach the next handler, and a plugin annotation
// handler uses the plugin's own Manager rather than the default one.
// 中间件写入的值要能被下游读到；插件的注解处理器使用插件自己的 Manager 而不是默认实例。
func TestPluginPassesContextAndManager(t *testing.T) {
	mgr := manager.NewManager(memory.NewStorage(), config.DefaultConfig())
	t.Cleanup(mgr.CloseManager)
	token, err := mgr.Login(t.Context(), "1000")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	plugin := NewPlugin(mgr)

	var sawSaContext bool
	var loginID string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		sawSaContext = r.Context().Value("satoken") != nil
		loginID, _ = stputil.FromContext(r.Context())
	})

	for name, handler := range map[string]http.Handler{
		"middleware": plugin.AuthMiddleware()(next),
		"annotation": plugin.GetHandler(next, &Annotation{CheckLogin: true}),
	} {
		t.Run(name, func(t *testing.T) {
			sawSaContext, loginID = false, ""
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set(mgr.GetTokenName(), token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK || loginID != "1000" {
				t.Fatalf("status = %d, loginID = %q; want 200 and 1000", rec.Code, loginID)
			}
			if name == "middleware" && !sawSaContext {
				t.Error("the Sa-Token context did not reach the next handler")
			}
		})
	}
}
