package storagetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
)

// Factory returns the storage under test. It may return the same instance on
// every call: the suite isolates its cases by key prefix, not by instance.
// Factory 返回被测存储。它可以每次都返回同一个实例：套件靠键前缀隔离用例，而不是靠实例。
type Factory func(t *testing.T) adapter.Storage

// longTTL is long enough never to elapse during a test run.
// longTTL 足够长，在一次测试运行期间不会到期。
const longTTL = time.Minute

// Run executes the conformance suite against the storage built by newStorage.
// Run 针对 newStorage 构造的存储执行一致性测试套件。
func Run(t *testing.T, newStorage Factory) {
	t.Helper()

	cases := []struct {
		name string
		fn   func(t *testing.T, s adapter.Storage, k keyFunc)
	}{
		{"Ping", testPing},
		{"SetGet", testSetGet},
		{"MissingKey", testMissingKey},
		{"SetOverwrites", testSetOverwrites},
		{"NonPositiveTTLPersists", testNonPositiveTTLPersists},
		{"ValuesRoundTrip", testValuesRoundTrip},
		{"Expiry", testExpiry},
		{"SetNX", testSetNX},
		{"SetNXConcurrent", testSetNXConcurrent},
		{"SetKeepTTL", testSetKeepTTL},
		{"GetDel", testGetDel},
		{"GetDelConcurrent", testGetDelConcurrent},
		{"Delete", testDelete},
		{"Exists", testExists},
		{"Expire", testExpire},
		{"ExpireZero", testExpireZero},
		{"TTL", testTTL},
		{"Scan", testScan},
		{"CanceledContext", testCanceledContext},
		{"ConcurrentAccess", testConcurrentAccess},
		{"Sets", testSets},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newStorage(t)
			tc.fn(t, s, newKeys(t, s))
		})
	}
}

// Has reports whether key exists, treating a failure as absent. It is a
// shorthand for tests.
// Has 判断键是否存在，查询失败按不存在处理。供测试简写使用。
func Has(s adapter.Storage, key string) bool {
	ok, err := s.Exists(context.Background(), key)
	return err == nil && ok
}

// keyFunc turns a short name into a key that is unique to one test case.
// keyFunc 把一个短名字转换成当前用例独占的键。
type keyFunc func(name string) string

// newKeys returns a keyFunc with a random prefix and registers the removal of
// every key it handed out.
// newKeys 返回一个带随机前缀的 keyFunc，并注册清理逻辑，结束时删除它发出的所有键。
func newKeys(t *testing.T, s adapter.Storage) keyFunc {
	t.Helper()

	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read() = %v, want nil", err)
	}
	prefix := "storagetest:" + hex.EncodeToString(buf) + ":"

	var (
		mu   sync.Mutex
		used []string
	)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		if len(used) > 0 {
			// t.Context is already canceled here | 此时 t.Context 已取消
			_ = s.Delete(context.Background(), used...)
		}
	})

	return func(name string) string {
		mu.Lock()
		defer mu.Unlock()
		key := prefix + name
		used = append(used, key)
		return key
	}
}

func mustSet(t *testing.T, s adapter.Storage, key, value string, ttl time.Duration) {
	t.Helper()
	if err := s.Set(t.Context(), key, value, ttl); err != nil {
		t.Fatalf("Set(%q) = %v, want nil", key, err)
	}
}

func wantValue(t *testing.T, s adapter.Storage, key, value string) {
	t.Helper()
	got, err := s.Get(t.Context(), key)
	if err != nil || got != value {
		t.Errorf("Get(%q) = %q, %v, want %q, nil", key, got, err, value)
	}
}

func wantMissing(t *testing.T, s adapter.Storage, key string) {
	t.Helper()
	if got, err := s.Get(t.Context(), key); !errors.Is(err, adapter.ErrNotFound) || got != "" {
		t.Errorf("Get(%q) = %q, %v, want \"\", ErrNotFound", key, got, err)
	}
}

func wantPersistent(t *testing.T, s adapter.Storage, key string) {
	t.Helper()
	if ttl, err := s.TTL(t.Context(), key); err != nil || ttl != adapter.NoExpiry {
		t.Errorf("TTL(%q) = %v, %v, want NoExpiry, nil", key, ttl, err)
	}
}

func wantExpiring(t *testing.T, s adapter.Storage, key string) {
	t.Helper()
	// Drivers may round to whole seconds | 驱动可能按整秒取整
	if ttl, err := s.TTL(t.Context(), key); err != nil || ttl <= 0 || ttl > longTTL+time.Second {
		t.Errorf("TTL(%q) = %v, %v, want within (0, %v]", key, ttl, err, longTTL)
	}
}

func testPing(t *testing.T, s adapter.Storage, _ keyFunc) {
	if err := s.Ping(t.Context()); err != nil {
		t.Errorf("Ping() = %v, want nil", err)
	}
}

func testSetGet(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "value", longTTL)
	wantValue(t, s, k("a"), "value")
	wantExpiring(t, s, k("a"))
}

func testMissingKey(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx := t.Context()
	wantMissing(t, s, k("m"))
	if _, err := s.GetDel(ctx, k("m")); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("GetDel() = %v, want ErrNotFound", err)
	}
	if _, err := s.TTL(ctx, k("m")); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("TTL() = %v, want ErrNotFound", err)
	}
	if err := s.Expire(ctx, k("m"), longTTL); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("Expire() = %v, want ErrNotFound", err)
	}
	if err := s.Expire(ctx, k("m"), 0); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("Expire(0) = %v, want ErrNotFound", err)
	}
	if err := s.SetKeepTTL(ctx, k("m"), "v"); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("SetKeepTTL() = %v, want ErrNotFound", err)
	}
	wantMissing(t, s, k("m"))
}

func testSetOverwrites(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "old", longTTL)
	mustSet(t, s, k("a"), "new", 0)
	wantValue(t, s, k("a"), "new")
	wantPersistent(t, s, k("a"))
}

func testNonPositiveTTLPersists(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("zero"), "v", 0)
	mustSet(t, s, k("negative"), "v", -time.Second)
	wantPersistent(t, s, k("zero"))
	wantPersistent(t, s, k("negative"))
}

func testValuesRoundTrip(t *testing.T, s adapter.Storage, k keyFunc) {
	values := []string{"", "line1\nline2", "nul\x00byte", "\xff\xfe", `{"json":true}`, strings.Repeat("x", 1<<16)}
	for i, value := range values {
		key := k("v" + string(rune('a'+i)))
		mustSet(t, s, key, value, longTTL)
		wantValue(t, s, key, value)
	}
}

func testExpiry(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx := t.Context()
	mustSet(t, s, k("a"), "v", time.Second)
	// Second-granularity drivers need more than two seconds | 秒级精度的驱动需要两秒以上
	time.Sleep(2100 * time.Millisecond)

	if ok, err := s.Exists(ctx, k("a")); err != nil || ok {
		t.Errorf("Exists() = %v, %v, want false, nil", ok, err)
	}
	if err := s.Expire(ctx, k("a"), longTTL); !errors.Is(err, adapter.ErrNotFound) {
		t.Errorf("Expire() revived an expired key: %v", err)
	}
	wantMissing(t, s, k("a"))
	if ok, err := s.SetNX(ctx, k("a"), "again", longTTL); err != nil || !ok {
		t.Errorf("SetNX() on an expired key = %v, %v, want true, nil", ok, err)
	}
}

func testSetNX(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx := t.Context()
	if ok, err := s.SetNX(ctx, k("a"), "first", longTTL); err != nil || !ok {
		t.Fatalf("SetNX() = %v, %v, want true, nil", ok, err)
	}
	if ok, err := s.SetNX(ctx, k("a"), "second", longTTL); err != nil || ok {
		t.Errorf("SetNX() again = %v, %v, want false, nil", ok, err)
	}
	wantValue(t, s, k("a"), "first")
	wantExpiring(t, s, k("a"))

	if ok, err := s.SetNX(ctx, k("p"), "v", 0); err != nil || !ok {
		t.Fatalf("SetNX(ttl 0) = %v, %v, want true, nil", ok, err)
	}
	wantPersistent(t, s, k("p"))
}

// winners runs fn concurrently and counts how many calls report success.
// winners 并发执行 fn，统计成功的次数。
func winners(fn func() bool) int {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		won int
	)
	for range 32 {
		wg.Go(func() {
			if fn() {
				mu.Lock()
				defer mu.Unlock()
				won++
			}
		})
	}
	wg.Wait()
	return won
}

func testSetNXConcurrent(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx, key := t.Context(), k("a")
	if got := winners(func() bool { ok, err := s.SetNX(ctx, key, "v", longTTL); return err == nil && ok }); got != 1 {
		t.Errorf("concurrent SetNX succeeded %d times, want 1", got)
	}
}

func testSetKeepTTL(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx := t.Context()
	mustSet(t, s, k("a"), "old", longTTL)
	mustSet(t, s, k("p"), "old", 0)
	for _, name := range []string{"a", "p"} {
		if err := s.SetKeepTTL(ctx, k(name), "new"); err != nil {
			t.Fatalf("SetKeepTTL() = %v, want nil", err)
		}
		wantValue(t, s, k(name), "new")
	}
	wantExpiring(t, s, k("a"))
	wantPersistent(t, s, k("p"))
}

func testGetDel(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "v", longTTL)
	if got, err := s.GetDel(t.Context(), k("a")); err != nil || got != "v" {
		t.Errorf("GetDel() = %q, %v, want %q, nil", got, err, "v")
	}
	wantMissing(t, s, k("a"))
}

func testGetDelConcurrent(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx, key := t.Context(), k("a")
	mustSet(t, s, key, "v", longTTL)
	if got := winners(func() bool { _, err := s.GetDel(ctx, key); return err == nil }); got != 1 {
		t.Errorf("concurrent GetDel succeeded %d times, want 1", got)
	}
}

func testDelete(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx := t.Context()
	mustSet(t, s, k("a"), "v", longTTL)
	mustSet(t, s, k("b"), "v", longTTL)
	if err := s.Delete(ctx, k("a"), k("b"), k("missing")); err != nil {
		t.Errorf("Delete() = %v, want nil", err)
	}
	wantMissing(t, s, k("a"))
	wantMissing(t, s, k("b"))
	if err := s.Delete(ctx); err != nil {
		t.Errorf("Delete() with no keys = %v, want nil", err)
	}
}

func testExists(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "", longTTL)
	for name, want := range map[string]bool{"a": true, "missing": false} {
		if got, err := s.Exists(t.Context(), k(name)); err != nil || got != want {
			t.Errorf("Exists(%q) = %v, %v, want %v, nil", name, got, err, want)
		}
	}
}

func testExpire(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "v", 0)
	if err := s.Expire(t.Context(), k("a"), longTTL); err != nil {
		t.Fatalf("Expire() = %v, want nil", err)
	}
	wantExpiring(t, s, k("a"))
	wantValue(t, s, k("a"), "v")
}

func testExpireZero(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "v", longTTL)
	mustSet(t, s, k("p"), "v", 0)
	for _, name := range []string{"a", "p"} {
		if err := s.Expire(t.Context(), k(name), 0); err != nil {
			t.Fatalf("Expire(0) = %v, want nil", err)
		}
		wantValue(t, s, k(name), "v")
		wantPersistent(t, s, k(name))
	}
}

func testTTL(t *testing.T, s adapter.Storage, k keyFunc) {
	mustSet(t, s, k("a"), "v", longTTL)
	mustSet(t, s, k("p"), "v", 0)
	wantExpiring(t, s, k("a"))
	wantPersistent(t, s, k("p"))
}

func testScan(t *testing.T, s adapter.Storage, k keyFunc) {
	want := []string{k("scan:a"), k("scan:b")}
	for _, key := range want {
		mustSet(t, s, key, "v", longTTL)
	}
	mustSet(t, s, k("other"), "v", longTTL)

	var got []string
	for key, err := range s.Scan(t.Context(), k("scan:*")) {
		if err != nil {
			t.Fatalf("Scan() = %v, want nil", err)
		}
		got = append(got, key)
	}
	slices.Sort(got)
	// Scanning may report a key twice | 扫描可能重复返回同一个键
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("Scan() = %v, want %v", got, want)
	}

	// Stopping early and writing during a scan must both be safe.
	// 提前停止以及扫描中写入都必须安全。
	for key, err := range s.Scan(t.Context(), k("scan:*")) {
		if err != nil {
			t.Fatalf("Scan() = %v, want nil", err)
		}
		if err := s.Delete(t.Context(), key); err != nil {
			t.Errorf("Delete() during Scan = %v, want nil", err)
		}
		break
	}
}

func testCanceledContext(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Set(ctx, k("a"), "v", longTTL); !errors.Is(err, context.Canceled) {
		t.Errorf("Set() = %v, want context.Canceled", err)
	}
	wantMissing(t, s, k("a"))
	if _, err := s.Get(ctx, k("a")); !errors.Is(err, context.Canceled) {
		t.Errorf("Get() = %v, want context.Canceled", err)
	}
}

func testConcurrentAccess(t *testing.T, s adapter.Storage, k keyFunc) {
	ctx, shared := t.Context(), k("shared")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 20 {
				_ = s.Set(ctx, shared, "v", longTTL)
				_, _ = s.Get(ctx, shared)
				_ = s.SetKeepTTL(ctx, shared, "v")
				_ = s.Expire(ctx, shared, longTTL)
				_, _ = s.TTL(ctx, shared)
				_ = s.Delete(ctx, shared)
			}
		})
	}
	wg.Wait()
}

// testSets checks the optional adapter.SetStore capability.
// testSets 检查可选的 adapter.SetStore 能力。
func testSets(t *testing.T, s adapter.Storage, k keyFunc) {
	sets, ok := s.(adapter.SetStore)
	if !ok {
		t.Skip("driver has no sets | 驱动不支持集合")
	}
	ctx := t.Context()
	key := k("set")

	add := func(member string, ttl time.Duration) {
		t.Helper()
		if err := sets.SAdd(ctx, key, member, ttl); err != nil {
			t.Fatalf("SAdd(%q, %s): %v", member, ttl, err)
		}
	}
	remove := func(members ...string) {
		t.Helper()
		if err := sets.SRem(ctx, key, members...); err != nil {
			t.Fatalf("SRem(%q): %v", members, err)
		}
	}
	wantMembers := func(want ...string) {
		t.Helper()
		got, err := sets.SMembers(ctx, key)
		if err != nil {
			t.Fatalf("SMembers: %v", err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("SMembers = %q, want %q", got, want)
		}
	}
	lifetime := func() time.Duration {
		t.Helper()
		ttl, err := s.TTL(ctx, key)
		if err != nil {
			t.Fatalf("TTL: %v", err)
		}
		return ttl
	}

	wantMembers()
	add("a", time.Hour)
	add("b", time.Minute)
	add("a", time.Minute)
	wantMembers("a", "b")
	// A shorter ttl must not shorten the set | 更短的 ttl 不能缩短集合有效期
	if ttl := lifetime(); ttl <= 30*time.Minute {
		t.Fatalf("TTL = %s, want about an hour", ttl)
	}

	add("c", 0)
	add("d", time.Minute)
	if ttl := lifetime(); ttl != adapter.NoExpiry {
		t.Fatalf("TTL = %s, a persistent set must stay persistent", ttl)
	}

	remove("a", "missing")
	wantMembers("b", "c", "d")
	remove("b", "c", "d")
	wantMembers()
}
