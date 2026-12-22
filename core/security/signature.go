package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// SignTemplate provides API parameter signing and verification | API 参数签名模板
type SignTemplate struct {
	store    *store.Store
	nonceTTL time.Duration
}

// NewSignTemplate creates a new signature template | 创建签名模板
func NewSignTemplate(storage adapter.Storage, prefix string, nonceTTL time.Duration) *SignTemplate {
	if nonceTTL <= 0 {
		nonceTTL = 5 * time.Minute
	}
	return &SignTemplate{
		store:    store.New(storage, prefix),
		nonceTTL: nonceTTL,
	}
}

// Sign generates an HMAC-SHA256 signature over the parameters, sorted and query
// escaped, so that a value containing "&" or "=" cannot read as more parameters.
// Sign 对排序并做查询转义后的参数生成 HMAC-SHA256 签名，含 "&"、"=" 的值不会被读成多个参数。
func (s *SignTemplate) Sign(params map[string]string, secret string) string {
	return signParams(params, secret, url.QueryEscape)
}

// SignV1 is the unescaped form used before v0.3. Different parameter sets can
// share a signature; use it only to talk to systems that still expect it.
// SignV1 是 v0.3 之前不转义的写法，不同参数集可能得到同一签名；仅用于对接仍使用它的存量系统。
//
// Deprecated: use Sign.
func (s *SignTemplate) SignV1(params map[string]string, secret string) string {
	return signParams(params, secret, func(v string) string { return v })
}

func signParams(params map[string]string, secret string, escape func(string) string) string {
	var sb strings.Builder
	for i, k := range slices.Sorted(maps.Keys(params)) {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(escape(k))
		sb.WriteByte('=')
		sb.WriteString(escape(params[k]))
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(sb.String()))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifySign verifies a signed request and records its nonce. timestamp and
// nonce are required; the timestamp may differ from now by maxAgeSeconds either
// way, the template's nonce TTL when that is not positive.
// VerifySign 验证签名请求并记录 nonce。timestamp 与 nonce 必填；时间戳与当前时间的偏差（前后）
// 不得超过 maxAgeSeconds，该值不为正时取模板的 nonce TTL。
func (s *SignTemplate) VerifySign(ctx context.Context, params map[string]string, secret, timestamp, nonce, signature string, maxAgeSeconds int64) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	window := s.nonceTTL
	if maxAgeSeconds > 0 {
		window = time.Duration(maxAgeSeconds) * time.Second
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: invalid timestamp", errs.ErrSignatureExpired)
	}
	if time.Since(time.Unix(ts, 0)).Abs() > window+time.Second {
		return errs.ErrSignatureExpired
	}
	if nonce == "" || secret == "" {
		return errs.ErrSignatureInvalid
	}

	signed := maps.Clone(params)
	if signed == nil {
		signed = make(map[string]string, 2)
	}
	signed["timestamp"], signed["nonce"] = timestamp, nonce
	if !hmac.Equal([]byte(signature), []byte(s.Sign(signed, secret))) {
		return errs.ErrSignatureInvalid
	}

	// Claimed only after the signature holds, and kept at least as long as the
	// timestamp stays acceptable.
	// 验签通过后才占用 nonce，保留时间不短于时间戳的可接受期。
	claimed, err := s.store.SetNX(ctx, layout.SignNonce(nonce), "1", max(s.nonceTTL, 2*window+time.Second))
	if err != nil {
		return err
	}
	if !claimed {
		return errs.ErrNonceAlreadyUsed
	}
	return nil
}
