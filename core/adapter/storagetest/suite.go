package storagetest

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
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
func Run(t *testing.T, newStorage Factory, quirks Quirks) {
	t.Helper()

	cases := []struct {
		name string
		fn   func(t *testing.T, s adapter.Storage, k keyFunc, q Quirks)
	}{
		{"Ping", testPing},
		{"SetGet", testSetGet},
		{"GetMissingKey", testGetMissingKey},
		{"SetOverwrites", testSetOverwrites},
		{"SetWithoutTTLPersists", testSetWithoutTTLPersists},
		{"ValuesRoundTrip", testValuesRoundTrip},
		{"Expiry", testExpiry},
		{"SetKeepTTL", testSetKeepTTL},
		{"SetKeepTTLMissingKey", testSetKeepTTLMissingKey},
		{"SetKeepTTLOnPersistentKey", testSetKeepTTLOnPersistentKey},
		{"Delete", testDelete},
		{"Exists", testExists},
		{"Expire", testExpire},
		{"ExpireMissingKey", testExpireMissingKey},
		{"ExpireZero", testExpireZero},
		{"TTL", testTTL},
		{"TTLMissingKey", testTTLMissingKey},
		{"Keys", testKeys},
		{"ConcurrentAccess", testConcurrentAccess},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newStorage(t)
			tc.fn(t, s, newKeys(t, s), quirks)
		})
	}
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
			_ = s.Delete(used...)
		}
	})

	return func(name string) string {
		key := prefix + name
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(used, key) {
			used = append(used, key)
		}
		return key
	}
}

// mustSet stores value at key or fails the test.
// mustSet 写入键值，失败则终止用例。
func mustSet(t *testing.T, s adapter.Storage, key, value string, ttl time.Duration) {
	t.Helper()
	if err := s.Set(key, value, ttl); err != nil {
		t.Fatalf("Set(%q, %q, %v) = %v, want nil", key, value, ttl, err)
	}
}

// wantValue asserts that key holds value.
// wantValue 断言 key 当前的值为 value。
func wantValue(t *testing.T, s adapter.Storage, key, value string) {
	t.Helper()
	got, err := s.Get(key)
	if err != nil {
		t.Fatalf("Get(%q) = _, %v, want nil error", key, err)
	}
	if got != value {
		t.Errorf("Get(%q) = %#v, want %q", key, got, value)
	}
}

// wantMissing asserts that key is reported as absent by both Get and Exists.
// wantMissing 断言 Get 与 Exists 都认为 key 不存在。
func wantMissing(t *testing.T, s adapter.Storage, key string) {
	t.Helper()
	got, err := s.Get(key)
	if err == nil {
		t.Errorf("Get(%q) = %#v, nil, want a non-nil error for a missing key", key, got)
	}
	if got != nil {
		t.Errorf("Get(%q) = %#v, _, want a nil value for a missing key", key, got)
	}
	if s.Exists(key) {
		t.Errorf("Exists(%q) = true, want false", key)
	}
}

func testPing(t *testing.T, s adapter.Storage, _ keyFunc, _ Quirks) {
	if err := s.Ping(); err != nil {
		t.Errorf("Ping() = %v, want nil", err)
	}
}

func testSetGet(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "value", longTTL)
	wantValue(t, s, k("a"), "value")
}

// testGetMissingKey pins the rule the whole login check relies on: a missing
// key is an error, never a nil value with a nil error.
// testGetMissingKey 固定登录校验所依赖的规则：键不存在必须返回错误，不能是「nil 值 + nil 错误」。
func testGetMissingKey(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	wantMissing(t, s, k("missing"))
}

func testSetOverwrites(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	mustSet(t, s, k("a"), "old", longTTL)
	mustSet(t, s, k("a"), "new", 0)
	wantValue(t, s, k("a"), "new")

	// The second Set carried no TTL, so the first one must be gone too.
	// 第二次 Set 没有带 TTL，所以第一次设置的 TTL 也必须被清除。
	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if want := -1 * q.sentinelUnit(); ttl != want {
		t.Errorf("TTL(%q) after Set without TTL = %v, want %v", k("a"), ttl, want)
	}
}

func testSetWithoutTTLPersists(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	mustSet(t, s, k("a"), "value", 0)
	wantValue(t, s, k("a"), "value")

	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if want := -1 * q.sentinelUnit(); ttl != want {
		t.Errorf("TTL(%q) = %v, want %v for a key without expiration", k("a"), ttl, want)
	}
}

func testValuesRoundTrip(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	values := map[string]string{
		"empty":     "",
		"space":     "  padded  ",
		"newline":   "line1\nline2\r\n",
		"unicode":   "中文 🙂 ñ",
		"json":      `{"loginId":"1000","device":"default"}`,
		"glob":      `a*b?c[d]\e`,
		"colon":     "KICK_OUT:1700000000",
		"null-byte": "a\x00b",
	}
	for name, value := range values {
		mustSet(t, s, k(name), value, longTTL)
		wantValue(t, s, k(name), value)
	}
}

func testExpiry(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "value", time.Second)
	wantValue(t, s, k("a"), "value")

	// Drivers may round to whole seconds, so allow up to two extra seconds.
	// 驱动可能按整秒取整，因此最多多等两秒。
	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := s.Get(k("a")); err != nil {
			wantMissing(t, s, k("a"))
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("Get(%q) still succeeds 3.5s after Set with a 1s TTL", k("a"))
}

func testSetKeepTTL(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "old", longTTL)

	if err := s.SetKeepTTL(k("a"), "new"); err != nil {
		t.Fatalf("SetKeepTTL(%q) = %v, want nil", k("a"), err)
	}
	wantValue(t, s, k("a"), "new")

	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if ttl <= longTTL/2 || ttl > longTTL {
		t.Errorf("TTL(%q) after SetKeepTTL = %v, want within (%v, %v]", k("a"), ttl, longTTL/2, longTTL)
	}
}

func testSetKeepTTLMissingKey(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	if err := s.SetKeepTTL(k("missing"), "value"); err == nil {
		t.Errorf("SetKeepTTL(%q) = nil, want an error for a missing key", k("missing"))
	}
	// A failed SetKeepTTL must not create the key | 失败的 SetKeepTTL 不能把键创建出来
	wantMissing(t, s, k("missing"))
}

func testSetKeepTTLOnPersistentKey(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	mustSet(t, s, k("a"), "old", 0)

	if err := s.SetKeepTTL(k("a"), "new"); err != nil {
		t.Fatalf("SetKeepTTL(%q) = %v, want nil", k("a"), err)
	}
	wantValue(t, s, k("a"), "new")

	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if want := -1 * q.sentinelUnit(); ttl != want {
		t.Errorf("TTL(%q) = %v, want %v: the key must stay persistent", k("a"), ttl, want)
	}
}

func testDelete(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "1", longTTL)
	mustSet(t, s, k("b"), "2", longTTL)
	mustSet(t, s, k("keep"), "3", longTTL)

	if err := s.Delete(k("a"), k("b"), k("missing")); err != nil {
		t.Fatalf("Delete(a, b, missing) = %v, want nil", err)
	}
	wantMissing(t, s, k("a"))
	wantMissing(t, s, k("b"))
	wantValue(t, s, k("keep"), "3")

	if err := s.Delete(k("missing")); err != nil {
		t.Errorf("Delete(missing) = %v, want nil", err)
	}
	if err := s.Delete(); err != nil {
		t.Errorf("Delete() with no keys = %v, want nil", err)
	}
}

func testExists(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	if s.Exists(k("a")) {
		t.Errorf("Exists(%q) = true before Set, want false", k("a"))
	}
	mustSet(t, s, k("a"), "value", longTTL)
	if !s.Exists(k("a")) {
		t.Errorf("Exists(%q) = false after Set, want true", k("a"))
	}
	// An empty value is still a present key | 值为空串的键仍然算存在
	mustSet(t, s, k("empty"), "", longTTL)
	if !s.Exists(k("empty")) {
		t.Errorf("Exists(%q) = false for an empty value, want true", k("empty"))
	}
}

func testExpire(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "value", 0)

	if err := s.Expire(k("a"), longTTL); err != nil {
		t.Fatalf("Expire(%q, %v) = %v, want nil", k("a"), longTTL, err)
	}
	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if ttl <= longTTL/2 || ttl > longTTL {
		t.Errorf("TTL(%q) after Expire = %v, want within (%v, %v]", k("a"), ttl, longTTL/2, longTTL)
	}
	wantValue(t, s, k("a"), "value")
}

func testExpireMissingKey(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	err := s.Expire(k("missing"), longTTL)
	if q.ExpireMissingKeyNoError {
		if err != nil {
			t.Errorf("Expire(missing) = %v, but the driver declares ExpireMissingKeyNoError; drop the quirk", err)
		}
	} else if err == nil {
		t.Errorf("Expire(missing) = nil, want an error")
	}
	// Either way the key must not appear | 无论哪种情况，键都不能因此出现
	wantMissing(t, s, k("missing"))
}

func testExpireZero(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	mustSet(t, s, k("a"), "value", longTTL)

	if err := s.Expire(k("a"), 0); err != nil {
		t.Fatalf("Expire(%q, 0) = %v, want nil", k("a"), err)
	}

	if q.ExpireZeroDeletesKey {
		if s.Exists(k("a")) {
			t.Errorf("Expire(%q, 0) kept the key, but the driver declares ExpireZeroDeletesKey; drop the quirk", k("a"))
		}
		return
	}

	wantValue(t, s, k("a"), "value")
	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if want := -1 * q.sentinelUnit(); ttl != want {
		t.Errorf("TTL(%q) after Expire(0) = %v, want %v", k("a"), ttl, want)
	}
}

func testTTL(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("a"), "value", longTTL)

	ttl, err := s.TTL(k("a"))
	if err != nil {
		t.Fatalf("TTL(%q) = _, %v, want nil error", k("a"), err)
	}
	if ttl <= longTTL/2 || ttl > longTTL {
		t.Errorf("TTL(%q) = %v, want within (%v, %v]", k("a"), ttl, longTTL/2, longTTL)
	}
}

func testTTLMissingKey(t *testing.T, s adapter.Storage, k keyFunc, q Quirks) {
	ttl, err := s.TTL(k("missing"))

	if q.TTLMissingKeyNoError {
		if err != nil {
			t.Errorf("TTL(missing) = _, %v, but the driver declares TTLMissingKeyNoError; drop the quirk", err)
		}
	} else if err == nil {
		t.Errorf("TTL(missing) = _, nil, want an error")
	}
	if want := -2 * q.sentinelUnit(); ttl != want {
		t.Errorf("TTL(missing) = %v, want %v", ttl, want)
	}
}

func testKeys(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	mustSet(t, s, k("account:1000:web"), "t1", longTTL)
	mustSet(t, s, k("account:1000:app"), "t2", longTTL)
	mustSet(t, s, k("account:2000:web"), "t3", longTTL)
	mustSet(t, s, k("token:t1"), "x", longTTL)

	tests := []struct {
		name    string
		pattern string
		want    []string
	}{
		{"prefix", k("account:1000:") + "*", []string{k("account:1000:app"), k("account:1000:web")}},
		{"wider prefix", k("account:") + "*", []string{k("account:1000:app"), k("account:1000:web"), k("account:2000:web")}},
		{"exact", k("token:t1"), []string{k("token:t1")}},
		{"no match", k("nothing:") + "*", nil},
	}
	for _, tt := range tests {
		got, err := s.Keys(tt.pattern)
		if err != nil {
			t.Errorf("%s: Keys(%q) = _, %v, want nil error", tt.name, tt.pattern, err)
			continue
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: Keys(%q) = %q, want %q", tt.name, tt.pattern, got, tt.want)
		}
	}
}

func testConcurrentAccess(t *testing.T, s adapter.Storage, k keyFunc, _ Quirks) {
	const (
		workers = 8
		rounds  = 50
	)
	shared := k("shared")
	mustSet(t, s, shared, "v", longTTL)

	// Pre-compute the keys: keyFunc must not be called from the goroutines below
	// after the test has started to clean up.
	// 预先生成键：下面的协程不应在用例开始清理之后再调用 keyFunc。
	own := make([]string, workers)
	for i := range workers {
		own[i] = k("own:" + string(rune('a'+i)))
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Go(func() {
			for range rounds {
				if err := s.Set(own[i], "v", longTTL); err != nil {
					errs <- err
					return
				}
				if _, err := s.Get(own[i]); err != nil {
					errs <- err
					return
				}
				// Operations on the shared key race with each other by design;
				// only the data-race detector and panics matter here.
				// 对共享键的操作本来就会相互竞争；这里只关心竞态检测器与 panic。
				_ = s.SetKeepTTL(shared, "v")
				_ = s.Expire(shared, longTTL)
				_, _ = s.Get(shared)
				_ = s.Exists(shared)
				_, _ = s.TTL(shared)
			}
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("operation on a key owned by one goroutine failed: %v", err)
	}
}
