package security

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/token"
)

// Refresh Token Implementation
// 刷新令牌实现
//
// Flow | 流程:
// 1. GenerateTokenPair() - Create access token + refresh token | 创建访问令牌 + 刷新令牌
// 2. Access token expires (short-lived, e.g. 2h) | 访问令牌过期（短期，如2小时）
// 3. RefreshAccessToken() - Use refresh token to get new access token | 使用刷新令牌获取新访问令牌
// 4. Refresh token expires (long-lived, 30 days) | 刷新令牌过期（长期，30天）
//
// Usage | 用法:
//   tokenInfo, _ := manager.LoginWithRefreshToken(loginID, "web")
//   // ... access token expires ...
//   newInfo, _ := manager.RefreshAccessToken(tokenInfo.RefreshToken)

// Constants for refresh token | 刷新令牌常量
const (
	DefaultRefreshTTL  = 30 * 24 * time.Hour // 30 days | 30天
	DefaultAccessTTL   = 2 * time.Hour       // 2 hours | 2小时
	RefreshTokenLength = 32                  // Refresh token byte length | 刷新令牌字节长度
	RefreshKeySuffix   = keys.RefreshNS      // Key suffix after prefix | 前缀后的键后缀
)

// Error variables | 错误变量
var (
	ErrInvalidRefreshToken = errs.ErrRefreshTokenInvalid
	ErrRefreshTokenExpired = errs.ErrRefreshTokenExpired
	ErrInvalidRefreshData  = errs.ErrInvalidRefreshData
)

// RefreshTokenInfo refresh token information | 刷新令牌信息
type RefreshTokenInfo struct {
	RefreshToken string `json:"refreshToken"` // Refresh token (long-lived) | 刷新令牌（长期有效）
	AccessToken  string `json:"accessToken"`  // Access token (short-lived) | 访问令牌（短期有效）
	LoginID      string `json:"loginID"`      // User login ID | 用户登录ID
	Device       string `json:"device"`       // Device type | 设备类型
	CreateTime   int64  `json:"createTime"`   // Creation timestamp | 创建时间戳
	ExpireTime   int64  `json:"expireTime"`   // Expiration timestamp | 过期时间戳
}

// refreshRecord is what is stored for a refresh token. Chain and Epoch stay out
// of RefreshTokenInfo, which applications hand to clients.
// refreshRecord 是刷新令牌的存储内容。Chain 与 Epoch 不放进 RefreshTokenInfo：后者会被应用交给客户端。
type refreshRecord struct {
	RefreshTokenInfo
	Chain string `json:"chain,omitempty"` // Shared by a token and its successors | 令牌与其继任者共用
	Epoch string `json:"epoch,omitempty"` // Must still be current, see RevokeAccount | 必须仍是当前值，见 RevokeAccount
}

// MarshalBinary implements encoding.BinaryMarshaler for Redis storage | 实现encoding.BinaryMarshaler接口用于Redis存储
func (r *RefreshTokenInfo) MarshalBinary() ([]byte, error) {
	return json.Marshal(r)
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler for Redis storage | 实现encoding.BinaryUnmarshaler接口用于Redis存储
func (r *RefreshTokenInfo) UnmarshalBinary(data []byte) error {
	return json.Unmarshal(data, r)
}

// RefreshTokenManager Refresh token manager | 刷新令牌管理器
type RefreshTokenManager struct {
	store          *store.Store
	tokenKeyPrefix string // Token key prefix | 令牌键前缀
	tokenGen       *token.Generator
	refreshTTL     time.Duration // Refresh token TTL | 刷新令牌有效期
	accessTTL      time.Duration // Access token TTL, used on its own | 单独使用时的访问令牌有效期
	grace          time.Duration // Reuse grace of a spent token | 已用令牌的宽限期
	sessions       Sessions      // Signs access tokens in and out | 负责访问令牌的登录与下线
}

// Sessions is what a RefreshTokenManager needs from the login system.
// Sessions 是 RefreshTokenManager 对登录系统的需求。
type Sessions interface {
	// Issue signs loginID in on device and returns the access token.
	// Issue 让 loginID 在 device 上登录并返回访问令牌。
	Issue(ctx context.Context, loginID, device string) (string, error)
	// Reissue replaces old with a new signed-in access token of the same
	// sign-in. It refuses an account that may not sign in and a sign-in that was
	// revoked.
	// Reissue 用新的已登录访问令牌替换 old，仍属于同一次登录；账号不允许登录或登录已被撤销时拒绝。
	Reissue(ctx context.Context, loginID, device, old string) (string, error)
	// Revoke signs an access token out; an unknown one is not an error.
	// Revoke 让访问令牌下线；令牌不存在不算错误。
	Revoke(ctx context.Context, accessToken string) error
}

// SetSessions replaces the built-in handling of token records with the login
// system's own. Set it before use.
// SetSessions 用登录系统自身的流程替换内置的记录处理。须在使用前设置。
func (rtm *RefreshTokenManager) SetSessions(sessions Sessions) {
	rtm.sessions = sessions
}

// NewRefreshTokenManager Creates a new refresh token manager | 创建新的刷新令牌管理器
// prefix: Redis key namespace (e.g. "satoken:" or "" for bare keys) | 键前缀（如 "satoken:" 或空前缀）
// cfg: configuration, see the Refresh* fields for the lifetimes | 配置，时长见 Refresh* 字段
func NewRefreshTokenManager(storage adapter.Storage, prefix, keyPrefix string, cfg *config.Config) *RefreshTokenManager {
	rtm := &RefreshTokenManager{
		store:          store.New(storage, prefix),
		tokenKeyPrefix: keyPrefix,
		tokenGen:       token.NewGenerator(cfg),
		refreshTTL:     cfg.RefreshTTL(),
		accessTTL:      cfg.RefreshAccessTTL(),
		grace:          cfg.RefreshGrace(),
	}
	rtm.sessions = records{rtm}
	return rtm
}

// GenerateTokenPair Generates access token and refresh token pair | 生成访问令牌和刷新令牌对
func (rtm *RefreshTokenManager) GenerateTokenPair(ctx context.Context, loginID, device string, accessTokenOverride ...string) (*RefreshTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	if loginID == "" {
		return nil, errors.New("loginID cannot be empty")
	}

	// Without an override the token is issued, and therefore stored, here; it is
	// signed out again if the pair cannot be completed.
	// 未指定时在此签发（并因此写入存储）访问令牌；无法完成整对令牌时再让它下线。
	var accessToken string
	issued := len(accessTokenOverride) == 0 || accessTokenOverride[0] == ""
	if issued {
		var err error
		if accessToken, err = rtm.sessions.Issue(ctx, loginID, device); err != nil {
			return nil, fmt.Errorf("failed to issue access token: %w", err)
		}
	} else {
		accessToken = accessTokenOverride[0]
	}

	rec, err := rtm.newChain(ctx, loginID, device, accessToken)
	if err != nil {
		if issued {
			err = errors.Join(err, rtm.sessions.Revoke(ctx, accessToken))
		}
		return nil, err
	}
	return &rec.RefreshTokenInfo, nil
}

// newChain issues the first refresh token of a sign-in and binds it.
// newChain 签发一次登录的第一个刷新令牌并绑定。
func (rtm *RefreshTokenManager) newChain(ctx context.Context, loginID, device, accessToken string) (*refreshRecord, error) {
	epoch, err := rtm.ensureEpoch(ctx, loginID, device)
	if err != nil {
		return nil, err
	}
	refreshToken, err := randomHex()
	if err != nil {
		return nil, err
	}
	chain, err := randomHex()
	if err != nil {
		return nil, err
	}

	// One access token has one refresh token | 一个访问令牌只对应一个刷新令牌
	if err := rtm.RevokeByAccessToken(ctx, accessToken); err != nil {
		return nil, err
	}

	now := time.Now()
	rec := &refreshRecord{
		RefreshTokenInfo: RefreshTokenInfo{
			RefreshToken: refreshToken,
			AccessToken:  accessToken,
			LoginID:      loginID,
			Device:       device,
			CreateTime:   now.Unix(),
			ExpireTime:   now.Add(rtm.refreshTTL).Unix(),
		},
		Chain: chain,
		Epoch: epoch,
	}
	if err := rtm.bind(ctx, rec, rtm.refreshTTL, rtm.setChain); err != nil {
		return nil, fmt.Errorf("failed to store refresh token: %w", errors.Join(err, rtm.unbind(ctx, rec)))
	}
	return rec, nil
}

// setChain points a new chain at its first token | 让新链指向第一个令牌
func (rtm *RefreshTokenManager) setChain(ctx context.Context, key, refreshToken string, ttl time.Duration) error {
	return rtm.store.Set(ctx, key, refreshToken, ttl)
}

// moveChain advances an existing chain, keeping its lifetime. A chain that was
// revoked meanwhile is gone and is not recreated.
// moveChain 推进已有的链并保留其有效期；期间被撤销的链已不存在，不会重建。
func (rtm *RefreshTokenManager) moveChain(ctx context.Context, key, refreshToken string, _ time.Duration) error {
	err := rtm.store.SetKeepTTL(ctx, key, refreshToken)
	if errors.Is(err, adapter.ErrNotFound) {
		return ErrInvalidRefreshToken
	}
	return err
}

// bind stores a refresh token with the entries that lead to it. The entry of the
// access token goes first: one that points at nothing is harmless, while a token
// that no revocation can find is not.
// bind 保存刷新令牌及指向它的条目。先写访问令牌的条目：指向空处的条目无害，
// 撤销时找不到的令牌则有害。
func (rtm *RefreshTokenManager) bind(ctx context.Context, rec *refreshRecord, ttl time.Duration,
	chain func(context.Context, string, string, time.Duration) error,
) error {
	if err := rtm.store.Set(ctx, layout.RefreshOf(rec.AccessToken), rec.RefreshToken, ttl); err != nil {
		return err
	}
	if err := store.SetJSON(ctx, rtm.store, rtm.getRefreshKey(rec.RefreshToken), rec, ttl); err != nil {
		return err
	}
	return chain(ctx, layout.RefreshChain(rec.Chain), rec.RefreshToken, ttl)
}

// unbind removes a refresh token and the entries that lead to it.
// unbind 删除刷新令牌及指向它的条目。
func (rtm *RefreshTokenManager) unbind(ctx context.Context, rec *refreshRecord) error {
	return rtm.store.Delete(ctx,
		rtm.getRefreshKey(rec.RefreshToken),
		layout.RefreshOf(rec.AccessToken),
		layout.RefreshChain(rec.Chain))
}

// claimLease bounds how long one exchange holds a refresh token; a crashed one
// frees it after this.
// claimLease 是一次换发占用刷新令牌的最长时间；中途崩溃的换发到期后自动释放。
const claimLease = time.Minute

// RefreshAccessToken exchanges a refresh token for a new pair. The token works
// once. Presenting it again within the reuse grace returns the same new pair, so
// that a retried or concurrent request does not sign the user out; after the
// grace it ends the whole chain, since two parties hold the token. The new
// refresh token keeps the original expiry. A failed exchange leaves the token
// usable unless the sign-in itself is over.
//
// RefreshAccessToken 用刷新令牌换取新的一对令牌。刷新令牌只能用一次。在宽限期内再次出示
// 会得到同一对新令牌，重试或并发请求不会让用户下线；超过宽限期再出示则终结整条链，
// 因为说明它被两方持有。新刷新令牌沿用原过期时间。换发失败时令牌仍可用，除非这次登录本身已结束。
func (rtm *RefreshTokenManager) RefreshAccessToken(ctx context.Context, refreshToken string) (*RefreshTokenInfo, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	if refreshToken == "" {
		return nil, ErrInvalidRefreshToken
	}

	// Only a missing token may be a replay; an outage is reported as such.
	// 只有令牌不存在才可能是重放；存储故障按故障返回。
	rec, err := rtm.load(ctx, refreshToken)
	if errors.Is(err, adapter.ErrNotFound) {
		return rtm.reused(ctx, refreshToken)
	}
	if err != nil {
		return nil, err
	}

	remaining := time.Until(time.Unix(rec.ExpireTime, 0))
	if remaining <= 0 {
		// The record expires on its own if this fails | 删除失败时记录也会自行过期
		_ = rtm.store.Delete(ctx, rtm.getRefreshKey(refreshToken))
		return nil, ErrRefreshTokenExpired
	}
	if err := rtm.checkEpoch(ctx, rec); err != nil {
		return nil, err
	}
	successor, err := randomHex()
	if err != nil {
		return nil, err
	}

	won, err := rtm.claim(ctx, refreshToken, successor)
	if err != nil {
		return nil, err
	}
	if !won {
		return rtm.reused(ctx, refreshToken)
	}
	// Another exchange may have finished between the read and the claim.
	// 读取与占用之间，另一次换发可能已经完成。
	switch rec, err = rtm.load(ctx, refreshToken); {
	case errors.Is(err, adapter.ErrNotFound):
		if err := rtm.release(ctx, refreshToken); err != nil {
			return nil, err
		}
		return rtm.reused(ctx, refreshToken)
	case err != nil:
		return nil, errors.Join(err, rtm.release(ctx, refreshToken))
	}
	return rtm.exchange(ctx, rec, successor, remaining)
}

// exchange issues the successor of a claimed refresh token. The old record stays
// until the very end, so that a failure has nothing to restore.
// exchange 为已占用的刷新令牌签发继任者。旧记录保留到最后一步，失败时无需恢复。
func (rtm *RefreshTokenManager) exchange(ctx context.Context, rec *refreshRecord, successor string, remaining time.Duration) (*RefreshTokenInfo, error) {
	spent := rec.RefreshToken
	// Written before the sign-in changes: without it a replay goes unnoticed.
	// 在改动登录状态之前写入：没有它就发现不了重放。
	if err := rtm.store.Set(ctx, layout.RefreshUsed(spent), rec.Chain, remaining); err != nil {
		return nil, errors.Join(err, rtm.release(ctx, spent))
	}

	next := *rec
	next.RefreshToken = successor
	accessToken, err := rtm.sessions.Reissue(ctx, rec.LoginID, rec.Device, rec.AccessToken)
	if err != nil {
		if final(err) {
			return nil, errors.Join(err, rtm.unbind(ctx, rec), rtm.release(ctx, spent))
		}
		// A revocation may have run while the old token was out of the store, and
		// the failed Reissue has put it back.
		// 旧令牌离开存储期间可能发生过撤销，而失败的 Reissue 又把它放了回去。
		if errors.Is(rtm.revoked(ctx, rec), ErrInvalidRefreshToken) {
			return nil, errors.Join(err, rtm.unbind(ctx, rec), rtm.release(ctx, spent), rtm.sessions.Revoke(ctx, rec.AccessToken))
		}
		return nil, errors.Join(err, rtm.release(ctx, spent))
	}
	next.AccessToken = accessToken

	if err := rtm.bind(ctx, &next, remaining, rtm.moveChain); err != nil {
		if errors.Is(err, ErrInvalidRefreshToken) {
			// The chain was revoked meanwhile | 期间整条链已被撤销
			return nil, errors.Join(err, rtm.abandon(ctx, rec, &next))
		}
		return nil, errors.Join(fmt.Errorf("failed to update refresh token: %w", err), rtm.rollback(ctx, rec, &next, remaining, false))
	}

	// A sign-out that ran meanwhile wins: revoking by token removes the entry of
	// the old access token, revoking by account or device changes the epoch, and
	// revoking the refresh token removes its record.
	// 期间发生的下线优先：按 Token 撤销会删掉旧访问令牌的条目，按账号或设备撤销会改变 epoch，
	// 撤销刷新令牌会删掉它的记录。
	switch err := rtm.checkEpoch(ctx, &next); {
	case errors.Is(err, ErrInvalidRefreshToken):
		return nil, errors.Join(err, rtm.abandon(ctx, rec, &next))
	case err != nil:
		return nil, errors.Join(err, rtm.rollback(ctx, rec, &next, remaining, false))
	}
	// Both entries are taken atomically, so a revocation and this commit cannot
	// both succeed. From here the old token no longer works.
	// 两个条目都原子地取走，撤销与提交不会同时成功。从这里起旧令牌失效。
	for i, key := range []string{layout.RefreshOf(rec.AccessToken), rtm.getRefreshKey(spent)} {
		switch _, err := rtm.store.GetDel(ctx, key); {
		case errors.Is(err, adapter.ErrNotFound):
			return nil, errors.Join(ErrInvalidRefreshToken, rtm.abandon(ctx, rec, &next))
		case err != nil:
			return nil, errors.Join(err, rtm.rollback(ctx, rec, &next, remaining, i > 0))
		}
	}

	// The exchange is done; what follows only tidies up and expires by itself.
	// 换发已完成；以下只是清理，失败时相应数据会自行过期。
	if rtm.grace > 0 {
		// The grace runs from now, when the new pair exists | 宽限从新令牌就绪时起算
		_ = rtm.store.Expire(ctx, layout.RefreshGrace(spent), rtm.grace)
	} else {
		_ = rtm.store.Delete(ctx, layout.RefreshGrace(spent))
	}
	return &next.RefreshTokenInfo, nil
}

// claim reserves a refresh token for one exchange; of concurrent callers only one
// gets true. The entry names the successor and later serves the reuse grace.
// claim 为一次换发占用刷新令牌，并发调用只有一个得到 true。该条目记录继任者，之后用于宽限期。
func (rtm *RefreshTokenManager) claim(ctx context.Context, refreshToken, successor string) (bool, error) {
	return rtm.store.SetNX(ctx, layout.RefreshGrace(refreshToken), successor, max(rtm.grace, claimLease))
}

// release gives up a claim after a failed exchange, so that it can be retried and
// cannot be retried into a pair that does not exist.
// release 在换发失败后放弃占用，使其可以重试。
func (rtm *RefreshTokenManager) release(ctx context.Context, refreshToken string) error {
	return rtm.store.Delete(ctx, layout.RefreshUsed(refreshToken), layout.RefreshGrace(refreshToken))
}

// abandon ends an exchange whose sign-in was revoked while it ran.
// abandon 结束一次执行期间登录已被撤销的换发。
func (rtm *RefreshTokenManager) abandon(ctx context.Context, rec, next *refreshRecord) error {
	return errors.Join(
		rtm.unbind(ctx, next),
		rtm.unbind(ctx, rec),
		rtm.release(ctx, rec.RefreshToken),
		rtm.sessions.Revoke(ctx, next.AccessToken))
}

// revoked returns ErrInvalidRefreshToken when the sign-in of rec was revoked.
// revoked 在 rec 所属登录已被撤销时返回 ErrInvalidRefreshToken。
func (rtm *RefreshTokenManager) revoked(ctx context.Context, rec *refreshRecord) error {
	_, err := rtm.store.Get(ctx, layout.RefreshOf(rec.AccessToken))
	if errors.Is(err, adapter.ErrNotFound) {
		return ErrInvalidRefreshToken
	}
	if err != nil {
		return err
	}
	return rtm.checkEpoch(ctx, rec)
}

// rollback undoes an exchange that failed after the access token was replaced:
// the old refresh token is bound to the new access token, which carries the
// sign-in now. taken says the entry of the old access token is already ours. A
// sign-in revoked meanwhile is not brought back; if the token cannot be stored,
// the new access token is revoked.
//
// rollback 撤销访问令牌已更换后失败的换发：旧刷新令牌改绑到承载这次登录的新访问令牌上。
// taken 表示旧访问令牌的条目已归本次所有。期间被撤销的登录不会恢复；写不进时撤销新访问令牌。
func (rtm *RefreshTokenManager) rollback(ctx context.Context, rec, next *refreshRecord, ttl time.Duration, taken bool) error {
	back := *rec
	back.AccessToken = next.AccessToken
	drop := rtm.store.Delete(ctx, rtm.getRefreshKey(next.RefreshToken))

	var err error
	if !taken {
		// Atomic, so that a concurrent revocation by token cannot be overlooked.
		// 原子取走，不会漏掉并发的按 Token 撤销。
		if _, err = rtm.store.GetDel(ctx, layout.RefreshOf(rec.AccessToken)); errors.Is(err, adapter.ErrNotFound) {
			err = ErrInvalidRefreshToken
		}
	}
	if err == nil {
		err = rtm.store.Set(ctx, layout.RefreshOf(back.AccessToken), back.RefreshToken, ttl)
	}
	if err == nil {
		err = store.SetJSON(ctx, rtm.store, rtm.getRefreshKey(back.RefreshToken), &back, ttl)
	}
	// Checked after the write: a revocation before this is seen here, one after
	// it reads the record just written.
	// 在写入之后检查：此前的撤销在这里可见，此后的撤销会读到刚写入的记录。
	if err == nil {
		err = rtm.rewindChain(ctx, &back, next.RefreshToken)
	}
	if err != nil {
		return errors.Join(drop, err, rtm.unbind(ctx, &back), rtm.release(ctx, rec.RefreshToken), rtm.sessions.Revoke(ctx, back.AccessToken))
	}
	return errors.Join(drop, rtm.release(ctx, rec.RefreshToken))
}

// rewindChain points a live chain back at rec; a revoked chain stays revoked.
// rewindChain 把仍存在的链指回 rec；已撤销的链保持撤销。
func (rtm *RefreshTokenManager) rewindChain(ctx context.Context, rec *refreshRecord, successor string) error {
	key := layout.RefreshChain(rec.Chain)
	current, err := rtm.store.Get(ctx, key)
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		return ErrInvalidRefreshToken
	case err != nil:
		return err
	case current == successor:
		return rtm.moveChain(ctx, key, rec.RefreshToken, 0)
	}
	return nil
}

// final reports whether err means the sign-in itself is over, so that the
// refresh token is dropped.
// final 判断 err 是否表示这次登录本身已经结束，此时丢弃刷新令牌。
func final(err error) bool {
	for _, target := range []error{
		errs.ErrAccountDisabled, errs.ErrKickedOut, errs.ErrTokenReplaced, errs.ErrActiveTimeout,
		errs.ErrTokenNotFound, errs.ErrTokenLoginIDMismatch, ErrInvalidRefreshToken,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// reused handles a refresh token that is spent or being exchanged: within the
// grace it returns the successor pair, after it the chain is revoked. A token
// that was never issued is simply invalid.
// reused 处理已用过或正在换发中的刷新令牌：宽限期内返回继任的一对令牌，超过则撤销整条链；
// 从未签发过的令牌只是无效。
func (rtm *RefreshTokenManager) reused(ctx context.Context, refreshToken string) (*RefreshTokenInfo, error) {
	chain, err := rtm.store.Get(ctx, layout.RefreshUsed(refreshToken))
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}

	successor, err := rtm.store.Get(ctx, layout.RefreshGrace(refreshToken))
	if errors.Is(err, adapter.ErrNotFound) {
		if err := rtm.revokeChain(ctx, chain); err != nil {
			return nil, err
		}
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	// Without a grace the entry only marks an exchange in progress.
	// 不设宽限时，该条目只表示换发正在进行。
	if rtm.grace <= 0 {
		return nil, ErrInvalidRefreshToken
	}

	// The winner may not have stored the successor yet, or it was used already;
	// neither is a reason to end the chain.
	// 赢家可能还没写入继任令牌，或它已被使用；两者都不是终结链的理由。
	rec, err := rtm.load(ctx, successor)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if err := rtm.checkEpoch(ctx, rec); err != nil {
		return nil, err
	}
	return &rec.RefreshTokenInfo, nil
}

// revokeChain ends a chain: its current refresh token, the entries that lead to
// it and its access token. The chain entry is taken first, which stops an
// exchange in progress, see moveChain; it is put back if the rest fails, so that
// the revocation can be retried.
// revokeChain 终结一条链：当前刷新令牌、指向它的条目以及它的访问令牌。先取走链条目以阻止
// 进行中的换发（见 moveChain）；后续步骤失败时放回，使撤销可以重试。
func (rtm *RefreshTokenManager) revokeChain(ctx context.Context, chain string) error {
	key := layout.RefreshChain(chain)
	current, err := rtm.store.GetDel(ctx, key)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	rec, err := rtm.load(ctx, current)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil
	}
	if err == nil {
		err = rtm.sessions.Revoke(ctx, rec.AccessToken)
	}
	if err == nil {
		err = rtm.unbind(ctx, rec)
	}
	if err != nil {
		_, restoreErr := rtm.store.SetNX(ctx, key, current, rtm.refreshTTL)
		return errors.Join(err, restoreErr)
	}
	return nil
}

// RevokeRefreshToken ends the sign-in of a refresh token: the token, its
// successors and their access token, as RFC 7009 recommends. An unknown token
// is not an error.
// RevokeRefreshToken 结束刷新令牌所属的登录：该令牌、它的继任者及访问令牌（RFC 7009 的建议）。
// 令牌不存在不算错误。
func (rtm *RefreshTokenManager) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	if refreshToken == "" {
		return nil
	}
	rec, err := rtm.load(ctx, refreshToken)
	var chain string
	switch {
	case errors.Is(err, adapter.ErrNotFound):
		// Already rotated: the client may have lost the response.
		// 已轮换：客户端可能丢了刷新响应。
		chain, err = rtm.store.Get(ctx, layout.RefreshUsed(refreshToken))
		if errors.Is(err, adapter.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		chain = rec.Chain
	}
	if err := rtm.revokeChain(ctx, chain); err != nil {
		return err
	}
	if rec == nil {
		return nil
	}
	// The named token too, should the chain have moved on | 链已前移时，指定的令牌也要清掉
	if err := rtm.sessions.Revoke(ctx, rec.AccessToken); err != nil {
		return err
	}
	return rtm.unbind(ctx, rec)
}

// RevokeByAccessToken revokes the refresh token bound to an access token, as
// signing that token out does.
// RevokeByAccessToken 撤销与访问令牌绑定的刷新令牌，访问令牌下线时调用。
func (rtm *RefreshTokenManager) RevokeByAccessToken(ctx context.Context, accessToken string) error {
	refreshToken, err := rtm.store.GetDel(ctx, layout.RefreshOf(accessToken))
	if errors.Is(err, adapter.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return rtm.store.Delete(ctx, rtm.getRefreshKey(refreshToken))
}

// RevokeAccount revokes every refresh token of loginID, including those whose
// access token has expired.
// RevokeAccount 撤销账号的全部刷新令牌，包括访问令牌已过期的。
func (rtm *RefreshTokenManager) RevokeAccount(ctx context.Context, loginID string) error {
	return rtm.bump(ctx, layout.RefreshEpoch(loginID))
}

// RevokeDevice is RevokeAccount for one device | 单个设备的 RevokeAccount
func (rtm *RefreshTokenManager) RevokeDevice(ctx context.Context, loginID, device string) error {
	return rtm.bump(ctx, layout.RefreshDeviceEpoch(loginID, device))
}

// bump changes an epoch. An account that never had a refresh token has none, so
// nothing is written for it.
// bump 改变 epoch。从未签发过刷新令牌的账号没有 epoch，也不会为它写入任何数据。
func (rtm *RefreshTokenManager) bump(ctx context.Context, key string) error {
	value, err := randomHex()
	if err != nil {
		return err
	}
	if err := rtm.store.SetKeepTTL(ctx, key, value); !errors.Is(err, adapter.ErrNotFound) {
		return err
	}
	return nil
}

// ensureEpoch makes sure the account and device epochs exist and outlive the
// refresh token about to be issued. Rotation keeps the original expiry, so no
// refresh token outlives its epochs.
// ensureEpoch 确保账号与设备的 epoch 存在，且存活时间不短于即将签发的刷新令牌。
// 轮换沿用原过期时间，因此任何刷新令牌都不会比它的 epoch 活得久。
func (rtm *RefreshTokenManager) ensureEpoch(ctx context.Context, loginID, device string) (string, error) {
	for _, key := range []string{layout.RefreshEpoch(loginID), layout.RefreshDeviceEpoch(loginID, device)} {
		value, err := randomHex()
		if err != nil {
			return "", err
		}
		if _, err := rtm.store.SetNX(ctx, key, value, rtm.refreshTTL); err != nil {
			return "", err
		}
		if err := rtm.store.Expire(ctx, key, rtm.refreshTTL); err != nil {
			return "", err
		}
	}
	return rtm.epoch(ctx, loginID, device)
}

func (rtm *RefreshTokenManager) epoch(ctx context.Context, loginID, device string) (string, error) {
	account, err := rtm.store.Get(ctx, layout.RefreshEpoch(loginID))
	if err != nil {
		return "", err
	}
	perDevice, err := rtm.store.Get(ctx, layout.RefreshDeviceEpoch(loginID, device))
	if err != nil {
		return "", err
	}
	return account + "." + perDevice, nil
}

// checkEpoch refuses a token issued before its account or device was revoked. A
// token stored by an older version has no epoch and is refused as well.
// checkEpoch 拒绝在账号或设备撤销之前签发的令牌；旧版本保存的令牌没有 epoch，同样拒绝。
func (rtm *RefreshTokenManager) checkEpoch(ctx context.Context, info *refreshRecord) error {
	current, err := rtm.epoch(ctx, info.LoginID, info.Device)
	if errors.Is(err, adapter.ErrNotFound) || (err == nil && current != info.Epoch) {
		return ErrInvalidRefreshToken
	}
	return err
}

func randomHex() (string, error) {
	b := make([]byte, RefreshTokenLength)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// records is the Sessions of a RefreshTokenManager used on its own: it manages
// the token records directly.
// records 是单独使用 RefreshTokenManager 时的 Sessions，直接管理 Token 记录。
type records struct{ rtm *RefreshTokenManager }

// Issue implements Sessions | 实现 Sessions
func (r records) Issue(ctx context.Context, loginID, device string) (string, error) {
	return r.write(ctx, loginID, device, "")
}

// write stores a new access token with data as its record, a fresh record when
// data is empty.
// write 以 data 作为记录保存一个新访问令牌；data 为空时生成新记录。
func (r records) write(ctx context.Context, loginID, device, data string) (string, error) {
	accessToken, err := r.rtm.tokenGen.GenerateWithTTL(loginID, device, r.rtm.accessTTL)
	if err != nil {
		return "", fmt.Errorf("failed to generate access token: %w", err)
	}
	if data == "" {
		now := time.Now().Unix()
		raw, err := json.Marshal(map[string]any{"loginId": loginID, "device": device, "createTime": now, "activeTime": now})
		if err != nil {
			return "", err
		}
		data = string(raw)
	}
	if err := r.rtm.store.Set(ctx, r.rtm.getTokenKey(accessToken), data, r.rtm.accessTTL); err != nil {
		return "", fmt.Errorf("failed to save access token: %w", err)
	}
	return accessToken, nil
}

// Reissue implements Sessions | 实现 Sessions
func (r records) Reissue(ctx context.Context, loginID, device, old string) (string, error) {
	data, err := r.rtm.store.Get(ctx, r.rtm.getTokenKey(old))
	if err != nil && !errors.Is(err, adapter.ErrNotFound) {
		return "", err
	}
	// A kicked-out or replaced token leaves a marker instead of a record.
	// 被踢下线或顶下线的 Token 留下的是标记而不是记录。
	if data == keys.MarkerKickout || data == keys.MarkerReplaced {
		return "", ErrInvalidRefreshToken
	}
	accessToken, err := r.write(ctx, loginID, device, data)
	if err != nil {
		return "", err
	}
	if err := r.Revoke(ctx, old); err != nil {
		return "", errors.Join(err, r.Revoke(ctx, accessToken))
	}
	return accessToken, nil
}

// Revoke implements Sessions | 实现 Sessions
func (r records) Revoke(ctx context.Context, accessToken string) error {
	return r.rtm.store.Delete(ctx, r.rtm.getTokenKey(accessToken))
}

// GetRefreshTokenInfo Gets refresh token information | 获取刷新令牌信息
func (rtm *RefreshTokenManager) GetRefreshTokenInfo(ctx context.Context, refreshToken string) (*RefreshTokenInfo, error) {
	if refreshToken == "" {
		return nil, ErrInvalidRefreshToken
	}
	rec, err := rtm.load(ctx, refreshToken)
	if errors.Is(err, adapter.ErrNotFound) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	return &rec.RefreshTokenInfo, nil
}

// load reads the record of a refresh token. A missing one is reported as
// adapter.ErrNotFound and an outage as itself.
// load 读取刷新令牌记录。不存在时返回 adapter.ErrNotFound，存储故障原样返回。
func (rtm *RefreshTokenManager) load(ctx context.Context, refreshToken string) (*refreshRecord, error) {
	raw, err := rtm.store.Get(ctx, rtm.getRefreshKey(refreshToken))
	if errors.Is(err, errs.ErrInvalidValueType) {
		return nil, ErrInvalidRefreshData
	}
	if err != nil {
		return nil, err
	}
	rec := &refreshRecord{}
	if err := json.Unmarshal([]byte(raw), rec); err != nil {
		return nil, ErrInvalidRefreshData
	}
	return rec, nil
}

// IsValid Checks if refresh token is valid | 检查刷新令牌是否有效
func (rtm *RefreshTokenManager) IsValid(ctx context.Context, refreshToken string) bool {
	if refreshToken == "" {
		return false
	}
	rec, err := rtm.load(ctx, refreshToken)
	if err != nil {
		return false
	}
	return time.Now().Unix() <= rec.ExpireTime && rtm.checkEpoch(ctx, rec) == nil
}

// getRefreshKey Gets storage key for refresh token | 获取刷新令牌的存储键
func (rtm *RefreshTokenManager) getRefreshKey(refreshToken string) string {
	return layout.Refresh(refreshToken)
}

// getTokenKey Gets token storage key | 获取Token存储键
func (rtm *RefreshTokenManager) getTokenKey(tokenValue string) string {
	return layout.Of(rtm.tokenKeyPrefix, tokenValue)
}
