package gozero

import (
	"encoding/json"
	"github.com/sa-tokens/sa-token-go/core/httpx"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
)

// apiErrorBody is the standard error JSON envelope for go-zero integration.
// apiErrorBody 为 go-zero 集成的标准错误 JSON 结构。
type apiErrorBody struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Error   string `json:"error"`
}

// writeErrorResponse writes the refusal that matches err | 按 err 写出对应的拒绝响应
func writeErrorResponse(w http.ResponseWriter, err error) {
	writeDecision(w, httpx.Deny(err))
}

// writeDecision writes a refusal | 写出拒绝响应
func writeDecision(w http.ResponseWriter, d httpx.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(d.Status)
	// The status is already sent; a failed write cannot be reported.
	// 状态码已经发出，写入失败无法再上报。
	// The status is sent; if the client is gone there is nothing left to do.
	// 状态码已发出；客户端断开时无事可做。
	_ = json.NewEncoder(w).Encode(apiErrorBody{Code: d.Code, Message: d.Message, Error: d.Detail})
}

// writeSuccessResponse writes standardized success JSON.
// writeSuccessResponse 写入标准化成功 JSON。
func writeSuccessResponse(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	// The status is sent; if the client is gone there is nothing left to do.
	// 状态码已发出；客户端断开时无事可做。
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    core.CodeSuccess,
		"message": "success",
		"data":    data,
	})
}
