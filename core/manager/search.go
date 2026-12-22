package manager

import (
	"context"
	"slices"
	"strings"

	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/session"
)

const (
	// defaultSearchSize applies when size is not positive | size 非正数时的默认值
	defaultSearchSize = 10
	// maxSearchWindow bounds start+size of one search | 单次搜索 start+size 的上限
	maxSearchWindow = 10_000
)

// window keeps the first limit distinct items of a stream, in order.
// window 按顺序保留数据流中最靠前的 limit 个不重复项。
type window struct {
	items []string
	limit int
	asc   bool
	full  bool // items was compacted to limit at least once | 至少整理出过 limit 项
}

// compare orders two items in the direction of the window.
// compare 按窗口的排序方向比较两项。
func (w *window) compare(a, b string) int {
	if w.asc {
		return strings.Compare(a, b)
	}
	return strings.Compare(b, a)
}

// add takes one item. It drops at once what cannot make it into the window and
// compacts when the buffer has grown to twice the limit.
// add 接收一项：进不了窗口的立即丢弃，缓冲增长到上限的两倍时整理一次。
func (w *window) add(id string) {
	// After a compaction items[limit-1] is the worst item still in the window.
	// 整理之后 items[limit-1] 是窗口内最靠后的一项。
	if w.full && w.compare(id, w.items[w.limit-1]) > 0 {
		return
	}
	w.items = append(w.items, id)
	if len(w.items) >= 2*w.limit {
		w.compact()
	}
}

// compact sorts the buffer, removes duplicates and cuts it to the limit.
// compact 对缓冲排序、去重并截断到上限。
func (w *window) compact() {
	slices.SortFunc(w.items, w.compare)
	w.items = slices.Compact(w.items)
	if len(w.items) >= w.limit {
		w.items = w.items[:w.limit]
		w.full = true
	}
}

// page returns up to size items from start of the compacted window; past the end
// it is empty.
// page 返回整理后窗口中从 start 起最多 size 项；超出末尾时为空。
func (w *window) page(start, size int) []string {
	start = min(start, len(w.items))
	return w.items[start:min(start+size, len(w.items))]
}

// search walks the keys of one namespace and returns one page of the ids that
// contain keyword, in sorted order. It keeps at most twice start+size ids in
// memory, whatever the number of keys; the time still grows with that number.
// keyword only filters results and never becomes part of the scan pattern.
//
// search 遍历一个命名空间的键，按顺序返回包含 keyword 的一页 ID。无论键有多少，内存中最多
// 保留 start+size 的两倍；耗时仍随键的总数增长。keyword 只用于过滤结果，不会拼进扫描模式。
func (m *Manager) search(ctx context.Context, namespace, keyword string, start, size int, asc bool) ([]string, error) {
	start = max(start, 0)
	if size <= 0 {
		size = defaultSearchSize
	}
	// Written without an addition that could overflow | 不做可能溢出的加法
	if size > maxSearchWindow || start > maxSearchWindow-size {
		return nil, errs.ErrSearchWindow
	}

	w := window{limit: start + size, asc: asc}
	for key, err := range m.store.Scan(ctx, layout.Pattern(namespace)) {
		if err != nil {
			return nil, err
		}
		if id := strings.TrimPrefix(key, namespace); strings.Contains(id, keyword) {
			w.add(id)
		}
	}
	w.compact()
	return w.page(start, size), nil
}

// The Search methods are for administration only: they walk the whole key space
// and SearchTokenValue returns live tokens. Never expose them to end users.
// start+size may not exceed 10000.
// Search 系列方法仅供管理端使用：它们遍历整个键空间，SearchTokenValue 返回可用的 Token，
// 不得开放给终端用户。start+size 不能超过 10000。

// SearchTokenValue returns the tokens containing keyword | 搜索包含 keyword 的 Token
func (m *Manager) SearchTokenValue(ctx context.Context, keyword string, start, size int, asc bool) ([]string, error) {
	return m.search(ctx, TokenKeyPrefix, keyword, start, size, asc)
}

// SearchSessionID returns the account session ids containing keyword | 搜索账号 Session ID
func (m *Manager) SearchSessionID(ctx context.Context, keyword string, start, size int, asc bool) ([]string, error) {
	return m.search(ctx, session.AccountSessionKeyPrefix, keyword, start, size, asc)
}

// SearchTokenSessionID returns the token-session ids containing keyword | 搜索 Token-Session ID
func (m *Manager) SearchTokenSessionID(ctx context.Context, keyword string, start, size int, asc bool) ([]string, error) {
	return m.search(ctx, session.TokenSessionKeyPrefix, keyword, start, size, asc)
}
