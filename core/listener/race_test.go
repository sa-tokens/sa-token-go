package listener

import (
	"sync"
	"testing"
)

// Triggering updates statistics and must not race or deadlock with writers,
// including when a filter reads the manager.
// 触发事件会写统计，不得与写操作发生竞态或死锁，过滤器回读管理器时也一样。
func TestTriggerConcurrentWithWriters(t *testing.T) {
	m := NewManager()
	m.EnableStats(true)
	m.AddFilter(func(data *EventData) bool { return m.IsEventEnabled(data.Event) })
	m.RegisterFunc(EventLogin, func(*EventData) {})

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				m.Trigger(&EventData{Event: EventLogin})
			}
		})
		wg.Go(func() {
			for range 50 {
				m.EnableEvent(EventLogin)
				m.GetStats()
			}
		})
	}
	wg.Wait()
	m.Wait()

	if got := m.GetStats().TotalTriggered; got != 16*50 {
		t.Fatalf("TotalTriggered = %d, want %d", got, 16*50)
	}
}
