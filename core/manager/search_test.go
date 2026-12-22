package manager

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// scanHook wraps a storage to disturb Scan | scanHook 包装存储以干扰 Scan
type scanHook struct {
	adapter.Storage
	twice  bool
	during func()
}

func (h scanHook) Scan(ctx context.Context, pattern string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		for key, err := range h.Storage.Scan(ctx, pattern) {
			if h.during != nil {
				h.during()
			}
			if !yield(key, err) || (h.twice && !yield(key, err)) {
				return
			}
		}
	}
}

// seedTokens stores one token key per id | 为每个 id 写入一个 Token 键
func seedTokens(t *testing.T, m *Manager, st adapter.Storage, ids []string) {
	t.Helper()
	for _, id := range ids {
		if err := st.Set(t.Context(), m.prefix+TokenKeyPrefix+id, "v", 0); err != nil {
			t.Fatal(err)
		}
	}
}

func newSearchManager(t *testing.T, st adapter.Storage) *Manager {
	t.Helper()
	m := NewManager(st, config.DefaultConfig())
	t.Cleanup(m.CloseManager)
	return m
}

// reference sorts everything and pages, the behaviour search must keep.
// reference 全量排序后分页，是 search 必须保持的行为。
func reference(ids []string, keyword string, start, size int, asc bool) []string {
	var out []string
	for _, id := range ids {
		if strings.Contains(id, keyword) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	if !asc {
		slices.Reverse(out)
	}
	start = min(start, len(out))
	return out[start:min(start+size, len(out))]
}

func TestSearch_MatchesReference(t *testing.T) {
	ids := make([]string, 500)
	for i := range ids {
		ids[i] = fmt.Sprintf("t%06d", rand.IntN(1_000_000)*1000+i)
	}
	mem := memory.NewStorage()
	for _, twice := range []bool{false, true} {
		m := newSearchManager(t, scanHook{Storage: mem, twice: twice})
		seedTokens(t, m, mem, ids)
		for _, keyword := range []string{"", "1", "42", "absent"} {
			for _, p := range [][2]int{{0, 1}, {0, 10}, {7, 3}, {490, 20}, {600, 5}} {
				for _, asc := range []bool{true, false} {
					got, err := m.SearchTokenValue(t.Context(), keyword, p[0], p[1], asc)
					if err != nil {
						t.Fatal(err)
					}
					if want := reference(ids, keyword, p[0], p[1], asc); !slices.Equal(got, want) {
						t.Fatalf("twice=%v %q %v asc=%v: got %v, want %v", twice, keyword, p, asc, got, want)
					}
				}
			}
		}
	}
}

func TestSearch_StopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	mem := memory.NewStorage()
	m := newSearchManager(t, scanHook{Storage: mem, during: cancel})
	seedTokens(t, m, mem, []string{"a", "b", "c"})
	if _, err := m.SearchTokenValue(ctx, "", 0, 10, true); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestSearch_ScanError(t *testing.T) {
	boom := errors.New("boom")
	st := storagetest.NewFaulty(memory.NewStorage())
	m := newSearchManager(t, st)
	st.Fail(storagetest.OpScan, boom)
	_, err := m.SearchTokenValue(t.Context(), "", 0, 10, true)
	if !errors.Is(err, boom) || !errors.Is(err, errs.ErrStorageUnavailable) {
		t.Errorf("error = %v, want the storage failure", err)
	}
}

func TestSearch_WindowLimit(t *testing.T) {
	m := newSearchManager(t, memory.NewStorage())
	for _, p := range [][2]int{{0, maxSearchWindow + 1}, {maxSearchWindow, 1}, {math.MaxInt, 1}, {1, math.MaxInt}, {math.MaxInt, math.MaxInt}} {
		if _, err := m.SearchTokenValue(t.Context(), "", p[0], p[1], true); !errors.Is(err, errs.ErrSearchWindow) {
			t.Errorf("start=%d size=%d: error = %v, want ErrSearchWindow", p[0], p[1], err)
		}
	}
	if _, err := m.SearchTokenValue(t.Context(), "", maxSearchWindow-1, 1, true); err != nil {
		t.Errorf("window at the limit: error = %v", err)
	}
}

func TestSearch_KeywordIsNotAPattern(t *testing.T) {
	mem := memory.NewStorage()
	m := newSearchManager(t, mem)
	seedTokens(t, m, mem, []string{"a*b", "a?b", "a[b", "axb"})
	for _, keyword := range []string{"*", "?", "["} {
		got, err := m.SearchTokenValue(t.Context(), keyword, 0, 10, true)
		if err != nil || !slices.Equal(got, []string{"a" + keyword + "b"}) {
			t.Errorf("keyword %q: got %v, %v", keyword, got, err)
		}
	}
}

func TestWindow_BoundedBuffer(t *testing.T) {
	w := window{limit: 10, asc: true}
	for range 100_000 {
		w.add(fmt.Sprintf("%09d", rand.IntN(1_000_000_000)))
		if len(w.items) >= 2*w.limit {
			t.Fatalf("buffer holds %d items", len(w.items))
		}
	}
}
