package storagetest

import "time"

// Quirks lists the places where a driver deviates from the reference behavior.
// The zero value describes the in-memory driver.
//
// A quirk is not a licence: the suite asserts that a declared quirk is really
// present, so a driver that gets fixed must also drop the declaration. This
// keeps the list an accurate record of the differences that still exist.
//
// Quirks 列出驱动与参考行为不一致的地方，零值对应内存驱动。
//
// 声明怪癖并不等于放行：套件会断言被声明的怪癖确实存在，驱动修复后必须同步删掉声明，
// 这样这份清单才始终是「目前仍然存在的差异」的准确记录。
type Quirks struct {
	// ExpireMissingKeyNoError is set when Expire on a missing key returns nil
	// instead of an error.
	// ExpireMissingKeyNoError 表示对不存在的键调用 Expire 时返回 nil 而不是错误。
	ExpireMissingKeyNoError bool

	// ExpireZeroDeletesKey is set when Expire(key, 0) removes the key instead of
	// making it persistent.
	// ExpireZeroDeletesKey 表示 Expire(key, 0) 会删除键，而不是把它改为永不过期。
	ExpireZeroDeletesKey bool

	// TTLMissingKeyNoError is set when TTL on a missing key returns a nil error.
	// TTLMissingKeyNoError 表示对不存在的键调用 TTL 时返回的错误为 nil。
	TTLMissingKeyNoError bool

	// TTLSentinelUnit is the unit of the "no expiration" (-1) and "missing key"
	// (-2) results of TTL. Zero means time.Second.
	// TTLSentinelUnit 是 TTL 返回「永不过期」(-1) 与「键不存在」(-2) 时使用的时间单位，
	// 零值表示 time.Second。
	TTLSentinelUnit time.Duration
}

// sentinelUnit returns the unit TTL uses for its negative results.
// sentinelUnit 返回 TTL 的负数结果所使用的单位。
func (q Quirks) sentinelUnit() time.Duration {
	if q.TTLSentinelUnit == 0 {
		return time.Second
	}
	return q.TTLSentinelUnit
}
