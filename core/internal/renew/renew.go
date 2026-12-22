// Package renew schedules asynchronous token renewal.
// Package renew 负责调度异步续期。
package renew

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/pool"
	"github.com/sa-tokens/sa-token-go/core/store"
)

// Scheduler decides when a token is due for renewal and runs the renewal in the background.
// Scheduler 判断 Token 是否到了续期时机，并在后台执行续期。
type Scheduler struct {
	Store  *store.Store
	Config *config.Config
	Pool   *pool.RenewPoolManager // nil uses a bounded set of goroutines | 为 nil 时使用有上限的 goroutine

	pending sync.Map     // token keys being renewed | 正在续期的 Token 键
	running atomic.Int64 // renewals in flight without a pool | 无协程池时进行中的续期数
}

// maxInline bounds the renewals run without a pool | 无协程池时同时进行的续期上限
const maxInline = 128

// Schedule runs renew in the background when the token stored at tokenKey is due.
// renewKey marks a renewal that happened within RenewInterval.
// Schedule 在 tokenKey 对应的 Token 到期续期时后台执行 renew；renewKey 标记 RenewInterval 内已续过期。
func (s *Scheduler) Schedule(ctx context.Context, tokenKey, renewKey string, renew func(context.Context)) {
	if !s.Config.AutoRenew || s.Config.Timeout <= 0 {
		return
	}
	ttl, err := s.Store.TTL(ctx, tokenKey)
	if err != nil {
		return
	}
	seconds := int64(ttl.Seconds())
	if seconds <= 0 || (s.Config.MaxRefresh > 0 && seconds > s.Config.MaxRefresh) {
		return
	}
	if s.Config.RenewInterval > 0 {
		if ok, _ := s.Store.Exists(ctx, renewKey); ok {
			return
		}
	}

	// Requests for one token share a single renewal | 同一 Token 的请求共用一次续期
	if _, busy := s.pending.LoadOrStore(tokenKey, struct{}{}); busy {
		return
	}
	// The renewal outlives the request, so it must not be cancelled with it.
	// 续期在请求结束后才执行，不能随请求一起取消。
	detached := context.WithoutCancel(ctx)
	task := func() {
		defer s.pending.Delete(tokenKey)
		renew(detached)
	}
	// A saturated or stopped pool skips this renewal; the next request retries.
	// 协程池已满或已停止时放弃本次续期，下一个请求会重试。
	if s.Pool != nil {
		if s.Pool.Submit(task) != nil {
			s.pending.Delete(tokenKey)
		}
		return
	}
	if s.running.Add(1) > maxInline {
		s.running.Add(-1)
		s.pending.Delete(tokenKey)
		return
	}
	go func() {
		defer s.running.Add(-1)
		task()
	}()
}
