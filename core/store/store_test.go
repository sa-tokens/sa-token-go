package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/errs"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stub answers Get and TTL the way other drivers and legacy data do.
// stub 模拟其他驱动和存量数据对 Get、TTL 的应答。
type stub struct {
	adapter.LegacyStorage
	value any
	ttl   time.Duration
}

func (s stub) Get(string) (any, error)           { return s.value, nil }
func (s stub) TTL(string) (time.Duration, error) { return s.ttl, nil }

func TestStore_Prefix(t *testing.T) {
	ctx := t.Context()
	driver := memory.NewStorage()
	s := store.New(driver, "p:")

	require.NoError(t, s.Set(ctx, "token:a", "v", 0))
	assert.True(t, storagetest.Has(driver, "p:token:a"))

	require.NoError(t, driver.Set(t.Context(), "other:token:b", "v", 0))
	found, err := s.Keys(ctx, "token:*")
	require.NoError(t, err)
	assert.Equal(t, []string{"token:a"}, found)

	require.NoError(t, s.Delete(ctx, "token:a"))
	assert.False(t, storagetest.Has(driver, "p:token:a"))
}

func TestStore_MissingKey(t *testing.T) {
	ctx := t.Context()
	s := store.New(memory.NewStorage(), "p:")

	_, err := s.Get(ctx, "no")
	assert.ErrorIs(t, err, adapter.ErrNotFound)
	assert.NotErrorIs(t, err, errs.ErrStorageUnavailable)

	_, err = s.TTL(ctx, "no")
	assert.ErrorIs(t, err, adapter.ErrNotFound)

	ok, err := s.Exists(ctx, "no")
	require.NoError(t, err)
	assert.False(t, ok)

	// A v1 driver may answer with a nil value and a nil error.
	// v1 驱动可能用「nil 值 + nil 错误」表示不存在。
	_, err = store.New(adapter.FromLegacy(stub{}), "").Get(ctx, "no")
	assert.ErrorIs(t, err, adapter.ErrNotFound)
}

func TestStore_OutageIsNotAMissingKey(t *testing.T) {
	ctx := t.Context()
	down := errors.New("connection refused")
	faulty := storagetest.NewFaulty(memory.NewStorage())
	faulty.FailAll(down)
	s := store.New(faulty, "p:")

	_, getErr := s.Get(ctx, "k")
	_, existsErr := s.Exists(ctx, "k")
	_, ttlErr := s.TTL(ctx, "k")
	_, keysErr := s.Keys(ctx, "*")
	for name, err := range map[string]error{
		"get":        getErr,
		"exists":     existsErr,
		"ttl":        ttlErr,
		"keys":       keysErr,
		"set":        s.Set(ctx, "k", "v", 0),
		"setKeepTTL": s.SetKeepTTL(ctx, "k", "v"),
		"delete":     s.Delete(ctx, "k"),
		"expire":     s.Expire(ctx, "k", time.Second),
	} {
		assert.ErrorIs(t, err, errs.ErrStorageUnavailable, name)
		assert.ErrorIs(t, err, down, name)
		assert.NotErrorIs(t, err, adapter.ErrNotFound, name)
	}
}

func TestStore_TTLSentinels(t *testing.T) {
	ctx := t.Context()
	for _, ttl := range []time.Duration{-1, -time.Second} {
		got, err := store.New(adapter.FromLegacy(stub{ttl: ttl}), "").TTL(ctx, "k")
		require.NoError(t, err)
		assert.Equal(t, store.NoExpiry, got)
	}
	for _, ttl := range []time.Duration{-2, -2 * time.Second} {
		_, err := store.New(adapter.FromLegacy(stub{ttl: ttl}), "").TTL(ctx, "k")
		assert.ErrorIs(t, err, adapter.ErrNotFound)
	}
}

func TestStore_ValueTypes(t *testing.T) {
	ctx := t.Context()

	got, err := store.New(adapter.FromLegacy(stub{value: []byte("b")}), "").Get(ctx, "k")
	require.NoError(t, err)
	assert.Equal(t, "b", got)

	_, err = store.New(adapter.FromLegacy(stub{value: 7}), "").Get(ctx, "k")
	assert.ErrorIs(t, err, errs.ErrInvalidValueType)
}

func TestStore_ExpireRequiresPositiveTTL(t *testing.T) {
	ctx := t.Context()
	s := store.New(memory.NewStorage(), "")
	require.NoError(t, s.Set(ctx, "k", "v", time.Minute))

	assert.Error(t, s.Expire(ctx, "k", 0))
	ttl, err := s.TTL(ctx, "k")
	require.NoError(t, err)
	assert.Positive(t, ttl)
}

func TestStore_JSON(t *testing.T) {
	type record struct{ Name string }
	ctx := t.Context()
	s := store.New(memory.NewStorage(), "")

	require.NoError(t, store.SetJSON(ctx, s, "k", record{Name: "a"}, 0))
	got, err := store.GetJSON[record](ctx, s, "k")
	require.NoError(t, err)
	assert.Equal(t, record{Name: "a"}, got)

	require.NoError(t, s.Set(ctx, "bad", "{", 0))
	_, err = store.GetJSON[record](ctx, s, "bad")
	assert.Error(t, err)
}

func TestStore_CanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	driver := memory.NewStorage()
	s := store.New(driver, "")

	assert.ErrorIs(t, s.Set(ctx, "k", "v", 0), context.Canceled)
	assert.False(t, storagetest.Has(driver, "k"))
}
