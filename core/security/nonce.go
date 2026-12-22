package security

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"strconv"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/internal/keys"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// Nonce Anti-Replay Attack Implementation
// Nonce 防重放攻击实现
//
// Flow | 流程:
// 1. Generate() - Create unique nonce and store with TTL | 生成唯一nonce并存储（带过期时间）
// 2. Verify() - Check existence and delete (one-time use) | 检查存在性并删除（一次性使用）
// 3. Auto-expire after TTL (default 5min) | TTL后自动过期（默认5分钟）
//
// Usage | 用法:
//   nonce, _ := manager.GenerateNonce()
//   valid := manager.VerifyNonce(nonce)  // true
//   valid = manager.VerifyNonce(nonce)   // false (replay prevented)

// Constants for nonce | Nonce常量
const (
	DefaultNonceTTL = 5 * time.Minute // Default nonce expiration | 默认nonce过期时间
	NonceLength     = 32              // Nonce byte length | Nonce字节长度
	NonceKeySuffix  = keys.NonceNS    // Key suffix after prefix | 前缀后的键后缀
)

// Error variables | 错误变量
var (
	ErrInvalidNonce = errs.ErrInvalidNonce
)

// NonceManager Nonce manager for anti-replay attacks | Nonce管理器，用于防重放攻击
type NonceManager struct {
	store *store.Store
	ttl   time.Duration
}

// NewNonceManager Creates a new nonce manager | 创建新的Nonce管理器
// prefix: Redis key namespace (e.g. "satoken:" or "" for bare keys) | 键前缀（如 "satoken:" 或空前缀）
// ttl: time to live, default 5 minutes | 过期时间，默认5分钟
func NewNonceManager(storage adapter.Storage, prefix string, ttl time.Duration) *NonceManager {
	if ttl == 0 {
		ttl = DefaultNonceTTL
	}
	return &NonceManager{
		store: store.New(storage, prefix),
		ttl:   ttl,
	}
}

// Generate Generates a new nonce and stores it | 生成新的nonce并存储
// Returns 64-char hex string | 返回64字符的十六进制字符串
func (nm *NonceManager) Generate(ctx context.Context) (string, error) {
	bytes := make([]byte, NonceLength)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}
	nonce := hex.EncodeToString(bytes)

	key := nm.getNonceKey(nonce)
	if err := nm.store.Set(ctx, key, strconv.FormatInt(time.Now().Unix(), 10), nm.ttl); err != nil {
		return "", fmt.Errorf("failed to store nonce: %w", err)
	}

	return nonce, nil
}

// Verify Verifies nonce and consumes it (one-time use) | 验证nonce并消费它（一次性使用）
// Returns false if nonce doesn't exist or already used | 如果nonce不存在或已使用则返回false
func (nm *NonceManager) Verify(ctx context.Context, nonce string) bool {
	if nonce == "" {
		return false
	}

	// Reading and removing is one step, so of concurrent callers only one wins,
	// across instances too. An outage refuses.
	// 读取与删除是一步完成的，并发调用（包括跨实例）只有一个成功；存储故障时拒绝。
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return false
	}
	_, err := nm.store.GetDel(ctx, nm.getNonceKey(nonce))
	return err == nil
}

// VerifyAndConsume Verifies and consumes nonce, returns error if invalid | 验证并消费nonce，无效时返回错误
func (nm *NonceManager) VerifyAndConsume(ctx context.Context, nonce string) error {
	if !nm.Verify(ctx, nonce) {
		return ErrInvalidNonce
	}
	return nil
}

// IsValid Checks if nonce is valid without consuming it | 检查nonce是否有效（不消费）
func (nm *NonceManager) IsValid(ctx context.Context, nonce string) bool {
	if nonce == "" {
		return false
	}

	key := nm.getNonceKey(nonce)

	return nm.exists(ctx, key)
}

// exists reports whether key is present; a storage failure counts as absent.
// exists 判断键是否存在；存储故障按不存在处理。
func (nm *NonceManager) exists(ctx context.Context, key string) bool {
	ok, _ := nm.store.Exists(ctx, key)
	return ok
}

// getNonceKey Gets storage key for nonce | 获取nonce的存储键
func (nm *NonceManager) getNonceKey(nonce string) string {
	return layout.Nonce(nonce)
}
