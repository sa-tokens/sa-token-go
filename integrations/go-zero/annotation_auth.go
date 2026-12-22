package gozero

import (
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"github.com/sa-tokens/sa-token-go/stputil"
)

// runAnnotationAuth runs the annotation checks and, on success, returns the
// request carrying the Sa-Token context.
// runAnnotationAuth 执行注解鉴权；成功时返回携带 Sa-Token 上下文的 request。
func runAnnotationAuth(w http.ResponseWriter, r *http.Request, manager func() *core.Manager, ann *Annotation) (*http.Request, bool) {
	rc := NewGoZeroContext(w, r)
	mgr := manager()
	d := httpx.Check(rc, mgr, ann)
	if !d.Allow {
		writeDecision(w, d)
		return r, false
	}
	r = r.WithContext(stputil.NewContext(r.Context(), d.LoginID))
	if ann != nil && ann.Ignore {
		return r, true
	}
	return attachSaTokenToRequest(w, r, core.NewContext(rc, mgr), d.LoginID), true
}
