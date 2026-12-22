package gf

import (
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// Get reads what Set wrote, and a permission middleware with an empty list still
// requires a signed-in caller.
// Get 读到 Set 写入的值；权限列表为空的中间件仍要求已登录。
func TestContextGetAndEmptyPermissionList(t *testing.T) {
	mgr := manager.NewManager(memory.NewStorage(), config.DefaultConfig())
	t.Cleanup(mgr.CloseManager)

	s := g.Server(t.Name())
	s.SetDumpRouterMap(false)
	s.SetAccessLogEnabled(false)
	s.SetAddr("127.0.0.1:0")
	s.BindHandler("/get", func(r *ghttp.Request) {
		rc := NewGFContext(r)
		_, before := rc.Get("k")
		rc.Set("k", "v")
		v, after := rc.Get("k")
		r.Response.Write(fmt.Sprintf("%v %v %v %s", before, after, v, rc.GetString("k")))
	})
	s.Group("/guarded", func(group *ghttp.RouterGroup) {
		group.Middleware(NewPlugin(mgr).HandlerPermissionRequiredMiddleware(MiddlewareTypeAnd, nil))
		group.GET("/", func(r *ghttp.Request) { r.Response.Write("reached") })
	})
	if err := s.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = s.Shutdown() })

	fetch := func(path string) string {
		res, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", s.GetListenedPort(), path))
		if err != nil {
			t.Fatalf("GET %s error = %v", path, err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(body)
	}

	if got := fetch("/get"); got != "false true v v" {
		t.Errorf("GET /get = %q, want %q", got, "false true v v")
	}
	if got := fetch("/guarded/"); got == "reached" {
		t.Error("an anonymous request passed the permission middleware")
	}
}
