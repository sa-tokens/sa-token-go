package pool

import (
	"sync"
	"testing"
)

// Stop may run concurrently with itself and with Submit.
// Stop 可以与自身、与 Submit 并发执行。
func TestStopConcurrent(t *testing.T) {
	m, err := NewRenewPoolManagerWithConfig(nil)
	if err != nil {
		t.Fatalf("NewRenewPoolManagerWithConfig() error = %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _ = m.Submit(func() {}) }) // may fail once stopped | 停止后允许失败
		wg.Go(m.Stop)
	}
	wg.Wait()

	if err := m.Submit(func() {}); err == nil {
		t.Fatal("Submit() after Stop() = nil, want an error")
	}
}
