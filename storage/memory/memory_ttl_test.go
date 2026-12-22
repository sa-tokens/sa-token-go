package memory

import (
	"testing"
	"time"
)

// A lifetime below one second is honoured instead of being cut to whole seconds.
// 不足一秒的有效期按实际时长生效，而不是按整秒截断。
func TestSubSecondTTL(t *testing.T) {
	s := NewStorage()
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Set(t.Context(), "k", "v", 200*time.Millisecond); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if ttl, err := s.TTL(t.Context(), "k"); err != nil || ttl != time.Second {
		t.Fatalf("TTL() = %v, %v; want 1s (rounded up)", ttl, err)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := s.Get(t.Context(), "k"); err == nil {
		t.Fatal("Get() after expiry error = nil")
	}
}
