package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"math/big"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/utils"
)

// Constants for token generation | Token生成常量
const (
	TikTokenLength      = 11 // TikTok-style short ID length | Tik风格短ID长度
	TikCharset          = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	HashRandomBytesLen  = 16 // Random bytes length for hash token | 哈希Token的随机字节长度
	TimestampRandomLen  = 8  // Random bytes length for timestamp token | 时间戳Token的随机字节长度
	DefaultSimpleLength = 16 // Default simple token length | 默认简单Token长度
)

// Error variables | 错误变量
var (
	ErrInvalidToken            = errs.ErrJWTInvalid
	ErrUnexpectedSigningMethod = errs.ErrUnexpectedSigningMethod
)

// Generator Token generator | Token生成器
type Generator struct {
	config *config.Config
}

// NewGenerator Creates a new token generator | 创建新的Token生成器
func NewGenerator(cfg *config.Config) *Generator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	return &Generator{
		config: cfg,
	}
}

// ============ Public Methods | 公共方法 ============

// Generate Generates token based on configured style | 根据配置的风格生成Token
func (g *Generator) Generate(loginID string, device string) (string, error) {
	return g.GenerateWithTTL(loginID, device, time.Duration(g.config.Timeout)*time.Second)
}

// GenerateWithTTL is Generate for a token that lives for ttl instead of the
// configured Timeout; ttl <= 0 means it does not expire. Only a JWT carries the
// lifetime, as its exp claim.
// GenerateWithTTL 与 Generate 相同，但 Token 的有效期是 ttl 而非配置的 Timeout；
// ttl <= 0 表示永不过期。只有 JWT 会携带有效期（exp 声明）。
func (g *Generator) GenerateWithTTL(loginID string, device string, ttl time.Duration) (string, error) {
	if loginID == "" {
		return "", errors.New("loginID cannot be empty")
	}

	switch g.config.TokenStyle {
	case config.TokenStyleUUID:
		return g.generateUUID()
	case config.TokenStyleSimple:
		return g.generateSimple(DefaultSimpleLength)
	case config.TokenStyleRandom32:
		return g.generateSimple(32)
	case config.TokenStyleRandom64:
		return g.generateSimple(64)
	case config.TokenStyleRandom128:
		return g.generateSimple(128)
	case config.TokenStyleJWT:
		return g.generateJWT(loginID, device, ttl)
	case config.TokenStyleHash:
		return g.generateHash(loginID, device)
	case config.TokenStyleTimestamp:
		return g.generateTimestamp(loginID, device)
	case config.TokenStyleTik:
		return g.generateTik()
	default:
		return g.generateUUID()
	}
}

// ============ Token Generation Methods | Token生成方法 ============

// generateUUID Generates UUID token | 生成UUID Token
func (g *Generator) generateUUID() (string, error) {
	u, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("failed to generate UUID: %w", err)
	}
	return u.String(), nil
}

// generateSimple Generates simple random string token | 生成简单随机字符串Token
func (g *Generator) generateSimple(length int) (string, error) {
	if length <= 0 {
		length = DefaultSimpleLength
	}

	token := utils.RandomString(length)
	if token == "" {
		return "", errors.New("failed to generate random string")
	}
	return token, nil
}

// generateJWT Generates JWT token | 生成JWT Token
func (g *Generator) generateJWT(loginID string, device string, ttl time.Duration) (string, error) {
	// iat has second precision, so without jti two tokens of one second would be
	// the same string.
	// iat 只精确到秒，没有 jti 时同一秒内的两个 Token 会是同一个字符串。
	id, err := uuid.NewRandom()
	if err != nil {
		return "", fmt.Errorf("failed to generate JWT id: %w", err)
	}
	now := time.Now()
	claims := jwt.MapClaims{
		"loginId": loginID,
		"device":  device,
		"iat":     now.Unix(),
		"jti":     id.String(),
	}

	// Without exp the token never expires | 没有 exp 的 Token 永不过期
	if ttl > 0 {
		claims["exp"] = now.Add(ttl).Unix()
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	secretKey, err := g.getJWTSecret()
	if err != nil {
		return "", err
	}

	signedToken, err := token.SignedString([]byte(secretKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT token: %w", err)
	}

	return signedToken, nil
}

// getJWTSecret returns the configured signing key. There is no default: a key
// that everybody knows would make every claim forgeable.
// getJWTSecret 返回配置的签名密钥。没有默认值：人人可知的密钥会让任何声明都能被伪造。
func (g *Generator) getJWTSecret() (string, error) {
	if len(g.config.JwtSecretKey) < config.MinJwtSecretLength {
		return "", fmt.Errorf("%w: JwtSecretKey must be at least %d bytes", errs.ErrInvalidConfig, config.MinJwtSecretLength)
	}
	return g.config.JwtSecretKey, nil
}

// ============ JWT Helper Methods | JWT辅助方法 ============

// ParseJWT Parses JWT token and returns claims | 解析JWT Token并返回声明
func (g *Generator) ParseJWT(tokenStr string) (jwt.MapClaims, error) {
	if tokenStr == "" {
		return nil, errors.New("token string cannot be empty")
	}

	secretKey, err := g.getJWTSecret()
	if err != nil {
		return nil, err
	}

	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (any, error) {
		// Verify signing method | 验证签名方法
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("%w: %v", ErrUnexpectedSigningMethod, token.Header["alg"])
		}
		return []byte(secretKey), nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to parse JWT: %w", err)
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		return claims, nil
	}

	return nil, ErrInvalidToken
}

// ValidateJWT Validates JWT token | 验证JWT Token
func (g *Generator) ValidateJWT(tokenStr string) error {
	_, err := g.ParseJWT(tokenStr)
	return err
}

// GetLoginIDFromJWT Extracts login ID from JWT token | 从JWT Token中提取登录ID
func (g *Generator) GetLoginIDFromJWT(tokenStr string) (string, error) {
	claims, err := g.ParseJWT(tokenStr)
	if err != nil {
		return "", err
	}

	loginID, ok := claims["loginId"].(string)
	if !ok {
		return "", errors.New("loginId not found in token claims")
	}

	return loginID, nil
}

// generateHash Generates SHA256 hash-based token | 生成SHA256哈希风格Token
func (g *Generator) generateHash(loginID string, device string) (string, error) {
	// Combine loginID, device, timestamp and random bytes | 组合 loginID、device、时间戳和随机字节
	randomBytes := make([]byte, HashRandomBytesLen)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	// Create hash input | 创建哈希输入
	data := fmt.Sprintf("%s:%s:%d:%s",
		loginID,
		device,
		time.Now().UnixNano(),
		hex.EncodeToString(randomBytes))

	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:]), nil
}

// generateTimestamp Generates timestamp-based token | 生成时间戳风格Token
func (g *Generator) generateTimestamp(loginID string, device string) (string, error) {
	// Format: timestamp_loginID_random | 格式：时间戳_loginID_随机数
	randomBytes := make([]byte, TimestampRandomLen)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	timestamp := time.Now().UnixMilli()
	random := hex.EncodeToString(randomBytes)
	return fmt.Sprintf("%d_%s_%s", timestamp, loginID, random), nil
}

// generateTik Generates short ID style token (like TikTok) | 生成Tik风格短ID Token（类似抖音）
func (g *Generator) generateTik() (string, error) {
	result := make([]byte, TikTokenLength)
	charsetLen := int64(len(TikCharset))

	for i := range result {
		num, err := rand.Int(rand.Reader, big.NewInt(charsetLen))
		if err != nil {
			return "", fmt.Errorf("failed to generate random number: %w", err)
		}
		result[i] = TikCharset[num.Int64()]
	}

	return string(result), nil
}
