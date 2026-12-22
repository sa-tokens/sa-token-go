package utils

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// MD5Hash computes MD5 hash of string | 计算MD5哈希
//
// Deprecated: MD5 is broken; do not use it for anything security related. | MD5 已不安全，不得用于任何安全用途。
func MD5Hash(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// SHA1Hash computes SHA1 hash of string | 计算SHA1哈希
//
// Deprecated: SHA-1 is broken; do not use it for anything security related. | SHA-1 已不安全。
func SHA1Hash(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// pkcs7Padding pads plaintext to AES block size | PKCS7填充
func pkcs7Padding(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := make([]byte, padding)
	for i := range padText {
		padText[i] = byte(padding)
	}
	return append(data, padText...)
}

// pkcs7Unpadding removes PKCS7 padding | 移除PKCS7填充
func pkcs7Unpadding(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty data")
	}
	padding := int(data[len(data)-1])
	if padding == 0 || padding > len(data) || padding > aes.BlockSize {
		return nil, errors.New("invalid padding")
	}
	for i := len(data) - padding; i < len(data); i++ {
		if data[i] != byte(padding) {
			return nil, errors.New("invalid padding")
		}
	}
	return data[:len(data)-padding], nil
}

// AESEncrypt encrypts plaintext using AES-CBC | AES-CBC加密
// key must be 16, 24, or 32 bytes for AES-128/192/256
//
// Deprecated: use AESGCMEncrypt; CBC without authentication can be tampered with and leaks through padding errors. | 请用 AESGCMEncrypt；无认证的 CBC 可被篡改并受填充预言攻击。
func AESEncrypt(plaintext string, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	data := pkcs7Padding([]byte(plaintext), aes.BlockSize)
	ciphertext := make([]byte, aes.BlockSize+len(data))

	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", fmt.Errorf("failed to generate IV: %w", err)
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[aes.BlockSize:], data)

	return hex.EncodeToString(ciphertext), nil
}

// AESDecrypt decrypts ciphertext using AES-CBC | AES-CBC解密
//
// Deprecated: use AESGCMDecrypt. | 请用 AESGCMDecrypt。
func AESDecrypt(ciphertextHex string, key []byte) (string, error) {
	ciphertext, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return "", fmt.Errorf("failed to decode hex: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	if len(ciphertext) < aes.BlockSize {
		return "", errors.New("ciphertext too short")
	}

	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]

	if len(ciphertext)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext is not a multiple of block size")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(ciphertext))
	mode.CryptBlocks(plaintext, ciphertext)

	plaintext, err = pkcs7Unpadding(plaintext)
	if err != nil {
		return "", fmt.Errorf("failed to unpad: %w", err)
	}

	return string(plaintext), nil
}

// PasswordHash hashes a password with salt using SHA256 | 密码加盐哈希（SHA256）
//
// Deprecated: use HashPassword; one round of SHA-256 is far too fast to protect passwords. | 请用 HashPassword；单轮 SHA-256 太快，保护不了密码。
func PasswordHash(password, salt string) string {
	h := sha256.Sum256([]byte(salt + password))
	return hex.EncodeToString(h[:])
}

// GenerateSalt generates a random salt of specified byte length | 生成随机盐值
func GenerateSalt(length int) string {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return ""
	}
	return hex.EncodeToString(bytes)
}

// Parameters of HashPassword | HashPassword 的参数
const (
	passwordScheme     = "pbkdf2-sha256"
	passwordIterations = 600_000 // OWASP recommendation for PBKDF2-SHA256 | OWASP 对 PBKDF2-SHA256 的建议值
	passwordSaltLength = 16
	passwordKeyLength  = 32
)

// HashPassword derives a storable hash of password with PBKDF2-SHA256 and a
// random salt. The result records its parameters, see VerifyPassword.
// HashPassword 用 PBKDF2-SHA256 加随机盐生成可存储的密码哈希，结果中带有参数，见 VerifyPassword。
func HashPassword(password string) (string, error) {
	salt := make([]byte, passwordSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, passwordKeyLength)
	if err != nil {
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s", passwordScheme, passwordIterations,
		hex.EncodeToString(salt), hex.EncodeToString(key)), nil
}

// VerifyPassword reports whether password matches a HashPassword result.
// VerifyPassword 判断密码是否匹配 HashPassword 的结果。
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	// The bound keeps a forged record from stalling the server.
	// 上限避免伪造的记录拖垮服务。
	if err != nil || iterations <= 0 || iterations > 10*passwordIterations {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// AESGCMEncrypt encrypts and authenticates plaintext; the nonce is prepended.
// key must be 16, 24 or 32 bytes.
// AESGCMEncrypt 加密并认证明文，随机数放在密文前。key 长度须为 16、24 或 32 字节。
func AESGCMEncrypt(plaintext string, key []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(gcm.Seal(nil, nil, []byte(plaintext), nil)), nil
}

// AESGCMDecrypt reverses AESGCMEncrypt and refuses altered data.
// AESGCMDecrypt 解密 AESGCMEncrypt 的结果，数据被改动时拒绝。
func AESGCMDecrypt(ciphertextHex string, key []byte) (string, error) {
	data, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return "", fmt.Errorf("failed to decode hex: %w", err)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, nil, data, nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}
	return string(plaintext), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}
