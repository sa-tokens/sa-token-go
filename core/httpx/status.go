// Package httpx holds the HTTP authorization logic shared by the web framework
// integrations. It decides; each integration only writes the response.
//
// Package httpx 存放各 Web 框架集成共用的鉴权逻辑：它只做判定，响应由各集成自己写出。
package httpx

import (
	"errors"
	"net/http"

	"github.com/sa-tokens/sa-token-go/core"
)

// internalMessage is all a client learns about an unexpected failure.
// internalMessage 是意外故障时客户端能看到的全部信息。
const internalMessage = "internal error"

// Decision is the outcome of an authorization check.
// Decision 是一次鉴权判定的结果。
type Decision struct {
	Allow   bool
	Status  int    // HTTP status of a refusal | 拒绝时的 HTTP 状态码
	Code    int    // Business code | 业务码
	Message string // Safe to show to the client | 可以展示给客户端
	Detail  string // Safe to show to the client | 可以展示给客户端
	LoginID string // Set when the caller is signed in | 调用方已登录时设置
}

// sentinels maps the errors the core returns to responses. Order matters where
// one error matches several entries.
// sentinels 把核心返回的错误映射为响应；一个错误匹配多项时顺序有意义。
var sentinels = []struct {
	err    error
	code   int
	status int
}{
	{core.ErrNotLogin, core.CodeNotLogin, http.StatusUnauthorized},
	{core.ErrTokenInvalid, core.CodeTokenInvalid, http.StatusUnauthorized},
	{core.ErrTokenExpired, core.CodeTokenExpired, http.StatusUnauthorized},
	{core.ErrTokenSessionTokenEmpty, core.CodeTokenInvalid, http.StatusUnauthorized},
	{core.ErrTokenSessionInvalidToken, core.CodeTokenInvalid, http.StatusUnauthorized},
	{core.ErrKickedOut, core.CodeKickedOut, http.StatusUnauthorized},
	{core.ErrTokenReplaced, core.CodeKickedOut, http.StatusUnauthorized},
	{core.ErrActiveTimeout, core.CodeActiveTimeout, http.StatusUnauthorized},
	{core.ErrSessionNotFound, core.CodeSessionError, http.StatusUnauthorized},
	{core.ErrPermissionDenied, core.CodePermissionDenied, http.StatusForbidden},
	{core.ErrRoleDenied, core.CodePermissionDenied, http.StatusForbidden},
	{core.ErrAccountDisabled, core.CodeAccountDisabled, http.StatusForbidden},
	{core.ErrDisableLevelExceeded, core.CodeAccountDisabled, http.StatusForbidden},
	{core.ErrMaxLoginCount, core.CodeMaxLoginCount, http.StatusForbidden},
	{core.ErrPathAuthRequired, core.CodePathAuthRequired, http.StatusUnauthorized},
	{core.ErrPathNotAllowed, core.CodePathNotAllowed, http.StatusForbidden},
	{core.ErrNotPassedSafeAuth, core.CodePermissionDenied, http.StatusForbidden},
	{core.ErrTokenNotFound, core.CodeNotFound, http.StatusNotFound},
	{core.ErrAccountNotFound, core.CodeNotFound, http.StatusNotFound},
	{core.ErrInvalidLoginID, core.CodeInvalidParameter, http.StatusBadRequest},
	{core.ErrInvalidDevice, core.CodeInvalidParameter, http.StatusBadRequest},
	{core.ErrInvalidConfig, core.CodeBadRequest, http.StatusBadRequest},
	{core.ErrFeatureNotSupported, core.CodeBadRequest, http.StatusBadRequest},
	{core.ErrNotInitialized, core.CodeServerError, http.StatusInternalServerError},
	{core.ErrStorageUnavailable, core.CodeStorageError, http.StatusInternalServerError},
	{core.ErrInvalidTokenData, core.CodeTokenInvalid, http.StatusUnauthorized},
	{core.ErrInvalidSessionData, core.CodeSessionError, http.StatusInternalServerError},
	{core.ErrInvalidValueType, core.CodeServerError, http.StatusInternalServerError},
}

// Deny turns err into a refusal. A nil err counts as "not logged in", so that a
// missing reason never becomes an approval.
// Deny 把 err 转成拒绝结果。err 为 nil 时按未登录处理，缺少原因绝不会变成放行。
func Deny(err error) Decision {
	if err == nil {
		err = core.ErrNotLogin
	}

	if saErr, ok := errors.AsType[*core.SaTokenError](err); ok {
		status := HTTPStatus(saErr.Code)
		detail := saErr.Error()
		if saErr.Err != nil {
			detail = saErr.Err.Error()
		}
		if status >= http.StatusInternalServerError {
			detail = saErr.Message
		}
		return Decision{Status: status, Code: saErr.Code, Message: saErr.Message, Detail: detail}
	}

	for _, s := range sentinels {
		if errors.Is(err, s.err) {
			text := s.err.Error()
			return Decision{Status: s.status, Code: s.code, Message: text, Detail: text}
		}
	}
	return Decision{
		Status:  http.StatusInternalServerError,
		Code:    core.CodeServerError,
		Message: internalMessage,
		Detail:  internalMessage,
	}
}

// HTTPStatus maps a Sa-Token business code to an HTTP status.
// HTTPStatus 把 Sa-Token 业务码映射为 HTTP 状态码。
func HTTPStatus(code int) int {
	switch code {
	case core.CodeNotLogin, core.CodeTokenInvalid, core.CodeTokenExpired,
		core.CodeActiveTimeout, core.CodeKickedOut, core.CodeSessionError:
		return http.StatusUnauthorized
	case core.CodePermissionDenied, core.CodeAccountDisabled, core.CodeMaxLoginCount:
		return http.StatusForbidden
	case core.CodeBadRequest, core.CodeInvalidParameter:
		return http.StatusBadRequest
	case core.CodeNotFound:
		return http.StatusNotFound
	case core.CodeServerError, core.CodeStorageError:
		return http.StatusInternalServerError
	}
	// Other codes of the 10001-19999 range describe permission or state.
	// 10001-19999 段的其他业务码表示权限或状态问题。
	if code >= 10001 && code < 20000 {
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}
