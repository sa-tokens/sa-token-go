package keys

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/sa-tokens/sa-token-go/core/errs"
)

// globMeta are the characters a SCAN pattern treats specially.
// globMeta 是 SCAN 模式中有特殊含义的字符。
const globMeta = `*?[]\`

// safeSegment reports whether s can be embedded in a key without changing what
// the key, or a pattern built from it, addresses.
// safeSegment 判断 s 拼进键后，是否不会改变键或匹配模式所指向的对象。
func safeSegment(s string) bool {
	return s != "" && !strings.ContainsAny(s, globMeta) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// CheckLoginID validates a login id used in a key | 校验用于拼键的 loginID
func CheckLoginID(loginID string) error {
	if !safeSegment(loginID) {
		return fmt.Errorf("%w: empty or contains a forbidden character", errs.ErrInvalidLoginID)
	}
	return nil
}

// CheckDevice validates a device. ':' is rejected because it separates the
// login id from the device: device "b:web" of account "a" is account "a:b".
// CheckDevice 校验设备标识。':' 是 loginID 与设备的分隔符，必须拒绝：
// 账号 "a" 的设备 "b:web" 实际指向账号 "a:b"。
func CheckDevice(device string) error {
	if !safeSegment(device) || strings.Contains(device, ":") {
		return fmt.Errorf("%w: empty or contains a forbidden character", errs.ErrInvalidDevice)
	}
	return nil
}

// CheckService validates a service tag | 校验 service 标识
func CheckService(service string) error {
	if !safeSegment(service) {
		return fmt.Errorf("%w: empty or contains a forbidden character", errs.ErrInvalidService)
	}
	return nil
}

// ValidToken reports whether a caller-supplied token may become part of a new key.
// ValidToken 判断调用方传入的 Token 能否用于新建键。
func ValidToken(token string) bool {
	return safeSegment(token)
}
