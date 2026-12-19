package storagetest_test

import (
	"errors"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// TestRunOnMemory runs the suite against the reference driver, which also
// keeps the suite itself honest.
// TestRunOnMemory 用参考驱动运行套件，同时也验证了套件自身。
func TestRunOnMemory(t *testing.T) {
	storagetest.Run(t, func(*testing.T) adapter.Storage {
		return memory.NewStorage()
	}, storagetest.Quirks{})
}

// TestRunOnFaultyWithoutFaults checks that the wrapper is transparent until a
// failure is configured.
// TestRunOnFaultyWithoutFaults 验证在配置故障之前，包装器是透明的。
func TestRunOnFaultyWithoutFaults(t *testing.T) {
	storagetest.Run(t, func(*testing.T) adapter.Storage {
		return storagetest.NewFaulty(memory.NewStorage())
	}, storagetest.Quirks{})
}

func TestFaulty(t *testing.T) {
	errDown := errors.New("storage down")

	t.Run("Fail affects only the chosen operation", func(t *testing.T) {
		f := storagetest.NewFaulty(memory.NewStorage())
		if err := f.Set("k", "v", 0); err != nil {
			t.Fatalf("Set() = %v, want nil", err)
		}

		f.Fail(storagetest.OpGet, errDown)

		if _, err := f.Get("k"); !errors.Is(err, errDown) {
			t.Errorf("Get() error = %v, want %v", err, errDown)
		}
		if !f.Exists("k") {
			t.Errorf("Exists() = false, want true: only Get was made to fail")
		}
	})

	t.Run("FailAll and Heal", func(t *testing.T) {
		f := storagetest.NewFaulty(memory.NewStorage())
		if err := f.Set("k", "v", 0); err != nil {
			t.Fatalf("Set() = %v, want nil", err)
		}

		f.FailAll(errDown)

		if err := f.Ping(); !errors.Is(err, errDown) {
			t.Errorf("Ping() = %v, want %v", err, errDown)
		}
		if err := f.Set("k2", "v", 0); !errors.Is(err, errDown) {
			t.Errorf("Set() = %v, want %v", err, errDown)
		}
		if f.Exists("k") {
			t.Errorf("Exists() = true during an outage, want false")
		}

		f.Heal()

		if got, err := f.Get("k"); err != nil || got != "v" {
			t.Errorf("Get() after Heal = %#v, %v, want %q, nil", got, err, "v")
		}
	})

	t.Run("Calls counts failed calls too", func(t *testing.T) {
		f := storagetest.NewFaulty(memory.NewStorage())
		f.Fail(storagetest.OpGet, errDown)
		_, _ = f.Get("a")
		_, _ = f.Get("b")
		if got := f.Calls(storagetest.OpGet); got != 2 {
			t.Errorf("Calls(OpGet) = %d, want 2", got)
		}
	})
}
