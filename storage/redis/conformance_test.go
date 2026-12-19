package redis

import (
	"os"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
)

// redisURLEnv names the environment variable holding the URL of a Redis
// instance the tests may write to, for example redis://127.0.0.1:6379/15.
// redisURLEnv 是一个环境变量名，其值为测试可以写入的 Redis 实例地址，
// 例如 redis://127.0.0.1:6379/15。
const redisURLEnv = "SATOKEN_TEST_REDIS_URL"

// newTestStorage connects to the Redis instance named by redisURLEnv and skips
// the test when the variable is not set, so a plain `go test` needs no server.
// newTestStorage 连接 redisURLEnv 指定的 Redis 实例；变量未设置时跳过用例，
// 这样直接执行 go test 不需要准备服务。
func newTestStorage(t *testing.T) adapter.Storage {
	t.Helper()

	url := os.Getenv(redisURLEnv)
	if url == "" {
		t.Skipf("%s is not set; skipping tests that need a Redis server", redisURLEnv)
	}

	s, err := NewStorage(url)
	if err != nil {
		t.Fatalf("NewStorage() = %v, want nil", err)
	}
	if closer, ok := s.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return s
}

// TestConformance runs the shared driver suite. The quirks below are the
// places where this driver currently differs from the in-memory one; each of
// them is a difference the core has to live with until the storage contract is
// revised.
// TestConformance 运行驱动通用套件。下面声明的怪癖是本驱动目前与内存驱动不一致的地方，
// 在存储契约修订之前，核心代码必须同时兼容这两种行为。
func TestConformance(t *testing.T) {
	// One client for the whole suite: the cases run in parallel and isolate
	// themselves by key prefix.
	// 整个套件共用一个客户端：各用例并行执行，靠键前缀相互隔离。
	s := newTestStorage(t)

	t.Run("suite", func(t *testing.T) {
		storagetest.Run(t, func(*testing.T) adapter.Storage { return s }, storagetest.Quirks{
			ExpireMissingKeyNoError: true,
			ExpireZeroDeletesKey:    true,
			TTLMissingKeyNoError:    true,
			TTLSentinelUnit:         time.Nanosecond,
		})
	})
}
