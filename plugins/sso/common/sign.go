package common

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	core "github.com/sa-tokens/sa-token-go/core"
)

// SignWindow is how far a signed request's timestamp may be from now.
// SignWindow 是签名请求的时间戳与当前时间允许的最大偏差。
const SignWindow = 5 * time.Minute

// HMACSign computes the hex-encoded HMAC-SHA256 over the sorted, escaped
// key=value pairs. Escaping keeps a value containing "&" from reading as two
// parameters.
// HMACSign 对排序并转义后的 key=value 计算 HMAC-SHA256。转义使含 "&" 的值不会被读成两个参数。
func HMACSign(secret string, params map[string]string) string {
	var b strings.Builder
	for i, k := range slices.Sorted(maps.Keys(params)) {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(k))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(params[k]))
	}
	mac := hmac.New(sha256.New, []byte(secret))
	// hash.Hash never returns an error | hash.Hash 不会返回错误
	mac.Write([]byte(b.String()))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignForm builds the form of a request to action, adding a timestamp, a nonce
// and the signature over all of it.
// SignForm 构造发给 action 的请求表单，附加时间戳、随机串和对全部内容的签名。
func SignForm(secret, action string, params map[string]string) url.Values {
	signed := maps.Clone(params)
	signed["timestamp"] = strconv.FormatInt(time.Now().Unix(), 10)
	signed["nonce"] = rand.Text()
	form := url.Values{}
	for k, v := range signed {
		form.Set(k, v)
	}
	// The action is signed but not sent, so a signature cannot be replayed
	// against another endpoint.
	// action 参与签名但不传输，签名因此不能拿到别的端点重放。
	signed["action"] = action
	form.Set("sign", HMACSign(secret, signed))
	return form
}

// VerifyForm checks a request built by SignForm. names lists the parameters of
// action; claim records the nonce and reports whether it was new.
// An empty secret verifies nothing.
// VerifyForm 校验 SignForm 构造的请求。names 是该 action 的参数名；claim 记录随机串并返回是否首次出现。
// 密钥为空时一律不通过。
func VerifyForm(ctx context.Context, secret, action string, get func(string) string, names []string,
	claim func(ctx context.Context, nonce string, ttl time.Duration) (bool, error)) error {
	invalid := core.NewSsoSignatureInvalidError(get("client"))
	nonce, sign := get("nonce"), get("sign")
	seconds, err := strconv.ParseInt(get("timestamp"), 10, 64)
	if secret == "" || nonce == "" || sign == "" || err != nil || time.Since(time.Unix(seconds, 0)).Abs() > SignWindow {
		return invalid
	}
	signed := map[string]string{"action": action, "timestamp": get("timestamp"), "nonce": nonce}
	for _, name := range names {
		if v := get(name); v != "" {
			signed[name] = v
		}
	}
	if !hmac.Equal([]byte(HMACSign(secret, signed)), []byte(sign)) {
		return invalid
	}
	// The nonce is claimed only after the signature holds, so nobody else can use
	// it up. It outlives the window in both directions.
	// 验签通过后才占用随机串，别人无法提前把它用掉；保留时间覆盖正反两个方向的窗口。
	fresh, err := claim(ctx, nonce, 2*SignWindow)
	if err != nil {
		return err
	}
	if !fresh {
		return invalid
	}
	return nil
}

// Actions of the signed calls between server and client | 服务端与客户端之间签名调用的动作名
const (
	ActionCheckTicket = "checkTicket"
	ActionSignout     = "signout"
	ActionLogoutCall  = "logoutCall"
)
