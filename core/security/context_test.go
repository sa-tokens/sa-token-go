package security

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

// cancelOnExists cancels the context between the lookup and the delete.
// cancelOnExists 在查询与删除之间取消 context。
type cancelOnExists struct {
	adapter.Storage
	cancel context.CancelFunc
}

func (d *cancelOnExists) Exists(ctx context.Context, key string) (bool, error) {
	defer d.cancel()
	return d.Storage.Exists(ctx, key)
}

func (d *cancelOnExists) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return d.Storage.Delete(ctx, keys...)
}

// A nonce that was accepted must be consumed even if the request is cancelled
// meanwhile, so that it cannot be replayed.
// 被接受的 nonce 即使请求中途取消也必须消费掉，不能被重放。
func TestNonceConsumedDespiteCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	d := &cancelOnExists{Storage: memory.NewStorage(), cancel: cancel}
	nm := NewNonceManager(d, "satoken:", 0)
	nonce, err := nm.Generate(t.Context())
	require.NoError(t, err)

	assert.True(t, nm.Verify(ctx, nonce))
	assert.False(t, nm.Verify(t.Context(), nonce), "nonce was replayed")
}
