package auth

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
)

// terminal is one token of an account; info is nil when its record is unreadable.
// terminal 是账号的一个 Token；记录读不出时 info 为 nil。
type terminal struct {
	token string
	info  *TokenInfo
}

// indexed returns the live tokens listed in the index of loginID and drops the
// stale members. supported is false when the driver has no sets.
// indexed 返回索引中仍然有效的 Token，并清掉失效成员；驱动不支持集合时 supported 为 false。
func (s *Service) indexed(ctx context.Context, loginID string) (list []terminal, supported bool, err error) {
	key := layout.Terminal(loginID)
	members, supported, err := s.Store.Members(ctx, key)
	if err != nil || !supported {
		return nil, supported, err
	}
	var stale []string
	for _, tokenValue := range members {
		info, err := s.Info(ctx, tokenValue)
		switch {
		case err == nil && info.LoginID == loginID:
			list = append(list, terminal{tokenValue, info})
		case errors.Is(err, adapter.ErrNotFound), errors.Is(err, errs.ErrKickedOut), errors.Is(err, errs.ErrTokenReplaced):
			stale = append(stale, tokenValue)
		case errors.Is(err, errs.ErrStorageUnavailable):
			return nil, true, err
		}
	}
	// Cleaning up is best effort: the next read filters them again.
	// 清理尽力而为：下次读取还会再过滤。
	_ = s.Store.RemoveMembers(ctx, key, stale...)
	return list, true, nil
}

// scanned returns the tokens named by the account keys, one per device. It walks
// the key space.
// scanned 返回账号键记录的 Token（每个设备一个），需要遍历键空间。
func (s *Service) scanned(ctx context.Context, loginID string) ([]terminal, []string, error) {
	found, err := s.Store.Keys(ctx, layout.AccountPattern(loginID))
	if err != nil {
		return nil, nil, err
	}
	prefix := layout.AccountPrefix(loginID)
	var list []terminal
	devices := make([]string, 0, len(found))
	for _, key := range found {
		devices = append(devices, strings.TrimPrefix(key, prefix))
		tokenValue, err := s.Store.Get(ctx, key)
		if err != nil {
			continue
		}
		info, _ := s.Record(ctx, tokenValue)
		list = append(list, terminal{tokenValue, info})
	}
	return list, devices, nil
}

// all merges the index with the account keys, so that tokens issued before the
// index existed are included.
// all 合并索引与账号键，包含索引出现之前签发的 Token。
func (s *Service) all(ctx context.Context, loginID string) ([]terminal, []string, error) {
	if err := keys.CheckLoginID(loginID); err != nil {
		return nil, nil, err
	}
	list, _, err := s.indexed(ctx, loginID)
	if err != nil {
		return nil, nil, err
	}
	scanned, devices, err := s.scanned(ctx, loginID)
	if err != nil {
		return nil, nil, err
	}
	for _, t := range scanned {
		if !slices.ContainsFunc(list, func(have terminal) bool { return have.token == t.token }) {
			list = append(list, t)
		}
	}
	for _, t := range list {
		if t.info != nil && !slices.Contains(devices, t.info.Device) {
			devices = append(devices, t.info.Device)
		}
	}
	return list, devices, nil
}

// Devices returns the devices of loginID that hold a token | 返回账号持有 Token 的设备
func (s *Service) Devices(ctx context.Context, loginID string) ([]string, error) {
	_, devices, err := s.all(ctx, loginID)
	return devices, err
}

// Tokens returns every token of loginID | 返回账号的全部 Token
func (s *Service) Tokens(ctx context.Context, loginID string) ([]string, error) {
	list, _, err := s.all(ctx, loginID)
	if err != nil {
		return nil, err
	}
	return tokensOf(list), nil
}

// loginTokens is Tokens for the login path: it uses the index alone and scans
// only for a driver without sets.
// loginTokens 是登录路径使用的 Tokens：只读索引，仅在驱动不支持集合时扫描。
func (s *Service) loginTokens(ctx context.Context, loginID string) ([]string, error) {
	list, supported, err := s.indexed(ctx, loginID)
	if err == nil && !supported {
		list, _, err = s.scanned(ctx, loginID)
	}
	if err != nil {
		return nil, err
	}
	return tokensOf(list), nil
}

func tokensOf(list []terminal) []string {
	tokens := make([]string, 0, len(list))
	for _, t := range list {
		tokens = append(tokens, t.token)
	}
	return tokens
}
