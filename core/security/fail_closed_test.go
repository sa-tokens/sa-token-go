package security

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// A signature whose nonce cannot be recorded is refused.
// nonce 无法记录时，签名校验必须失败。
func TestSecurity_S9_UnrecordedNonceRefused(t *testing.T) {
	faulty := storagetest.NewFaulty(memory.NewStorage())
	tpl := NewSignTemplate(faulty, "satoken:", time.Minute)
	down := errors.New("storage down")
	faulty.Fail(storagetest.OpSetNX, down)

	now := strconv.FormatInt(time.Now().Unix(), 10)
	sig := tpl.Sign(map[string]string{"a": "1", "timestamp": now, "nonce": "n1"}, "secret")
	err := tpl.VerifySign(t.Context(), map[string]string{"a": "1"}, "secret", now, "n1", sig, 0)
	if !errors.Is(err, down) {
		t.Errorf("VerifySign() error = %v, want the storage error", err)
	}
}
