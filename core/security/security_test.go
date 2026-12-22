package security

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// race runs f from several goroutines and returns how many calls succeeded.
// race 并发执行 f，返回成功次数。
func race(f func() bool) int32 {
	var (
		wg sync.WaitGroup
		ok atomic.Int32
	)
	for range 8 {
		wg.Go(func() {
			if f() {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	return ok.Load()
}

func TestSecurity_S8_OneTimeValuesAreUsedOnce(t *testing.T) {
	storage := memory.NewStorage()
	temp := NewTempTokenManager(storage, "p:")
	// Two managers stand for two instances: a process lock cannot help here.
	// 两个管理器代表两个实例：进程内的锁在这里无效。
	nonces := []*NonceManager{NewNonceManager(storage, "p:", time.Minute), NewNonceManager(storage, "p:", time.Minute)}
	for range 50 {
		info, err := temp.CreateTempToken(t.Context(), "u", 60, "")
		if err != nil {
			t.Fatalf("CreateTempToken() error = %v", err)
		}
		if got := race(func() bool { _, err := temp.VerifyTempToken(t.Context(), info.Token); return err == nil }); got != 1 {
			t.Fatalf("temp token used %d times", got)
		}
		nonce, err := nonces[0].Generate(t.Context())
		if err != nil {
			t.Fatalf("Generate() error = %v", err)
		}
		var i atomic.Int32
		if got := race(func() bool { return nonces[i.Add(1)%2].Verify(t.Context(), nonce) }); got != 1 {
			t.Fatalf("nonce used %d times", got)
		}
	}
}

func TestSecurity_S9_SignatureRequiresFreshness(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	s := NewSignTemplate(memory.NewStorage(), "p:", time.Minute)
	params := map[string]string{"a": "1"}
	sign := func(ts, nonce string) string {
		all := map[string]string{"a": "1"}
		if ts != "" {
			all["timestamp"] = ts
		}
		if nonce != "" {
			all["nonce"] = nonce
		}
		return s.Sign(all, secret)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	future := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)

	for name, tc := range map[string]struct {
		ts, nonce string
		age       int64
	}{
		"no nonce":     {now, "", 60},
		"no timestamp": {"", "n1", 60},
		"future":       {future, "n2", 60},
		"age disabled": {"1", "n3", 0},
	} {
		if s.VerifySign(t.Context(), params, secret, tc.ts, tc.nonce, sign(tc.ts, tc.nonce), tc.age) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A bad signature must not use the nonce up | 签名错误不能占用 nonce
	if s.VerifySign(t.Context(), params, secret, now, "n4", "bad", 60) == nil {
		t.Fatal("bad signature accepted")
	}
	if err := s.VerifySign(t.Context(), params, secret, now, "n4", sign(now, "n4"), 60); err != nil {
		t.Errorf("valid request after a bad one = %v", err)
	}
	if s.Sign(map[string]string{"a": "1&b=2"}, secret) == s.Sign(map[string]string{"a": "1", "b": "2"}, secret) {
		t.Error("different parameter sets share a signature")
	}
}
