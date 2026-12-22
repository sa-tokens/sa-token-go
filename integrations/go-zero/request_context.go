package gozero

import (
	"context"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
)

// attachSaTokenToRequest injects Sa-Token context and optional loginID into request context.
// attachSaTokenToRequest 将 Sa-Token 上下文及可选 loginID 注入 request，并返回新 *http.Request。
func attachSaTokenToRequest(w http.ResponseWriter, r *http.Request, saCtx *core.SaTokenContext, loginID string) *http.Request {
	gz := &GoZeroContext{w: w, r: r, ctx: r.Context()}
	gz.SetKey(ctxKeySaToken, saCtx)
	if loginID != "" {
		gz.SetKey(ctxKeyLoginID, loginID)
	}
	return gz.Request()
}

// attachTokenToRequest injects raw token into request context.
// attachTokenToRequest 将原始 token 注入 request context。
func attachTokenToRequest(r *http.Request, token string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKeyToken, token))
}
