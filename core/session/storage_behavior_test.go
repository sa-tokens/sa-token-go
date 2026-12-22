package session_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionStorage_RoundTripAndKeys(t *testing.T) {
	st := memory.NewStorage()
	s := session.NewSession("u1", st, "p:")
	require.NoError(t, s.Set(t.Context(), "k", "v", time.Minute))
	assert.True(t, storagetest.Has(st, "p:session:u1"))

	for _, load := range []func() (*session.Session, error){
		func() (*session.Session, error) { return session.Load(t.Context(), "u1", st, "p:") },
		func() (*session.Session, error) { return session.LoadWithKeyPrefix(t.Context(), "u1", st, "p:", "") },
	} {
		got, err := load()
		require.NoError(t, err)
		assert.Equal(t, "v", got.GetString("k"))
		require.NoError(t, got.Renew(t.Context(), time.Hour))
		require.NoError(t, got.Set(t.Context(), "k2", "v2"))
	}

	require.NoError(t, st.Set(t.Context(), "p:custom-session:c", `{"id":"c"}`, 0))
	custom, err := session.LoadWithKeyPrefix(t.Context(), "c", st, "p:", session.CustomSessionKeyPrefix)
	require.NoError(t, err)
	assert.Equal(t, session.TypeCustom, custom.Type)

	require.NoError(t, s.Destroy(t.Context()))
	assert.False(t, storagetest.Has(st, "p:session:u1"))
	assert.ErrorIs(t, s.Renew(t.Context(), time.Minute), adapter.ErrNotFound)
}

type numberStorage struct{ adapter.LegacyStorage }

func (numberStorage) Get(string) (any, error) { return 7, nil }

// Only an absent session is "not found"; an outage is reported as itself.
// 只有不存在的会话才是 not found；存储故障如实返回。
func TestSessionStorage_LoadErrors(t *testing.T) {
	st := memory.NewStorage()

	_, err := session.Load(t.Context(), "none", st, "")
	assert.Equal(t, session.ErrSessionNotFound, err)

	// A v1 driver can hold a value that is not text | v1 驱动可能存有非文本值
	_, err = session.Load(t.Context(), "num", adapter.FromLegacy(numberStorage{}), "")
	assert.ErrorIs(t, err, session.ErrInvalidSessionData)

	require.NoError(t, st.Set(t.Context(), "session:bad", "{", 0))
	_, err = session.Load(t.Context(), "bad", st, "")
	assert.ErrorIs(t, err, session.ErrInvalidSessionData)

	require.NoError(t, st.Set(t.Context(), "session:bytes", `{"id":"bytes"}`, 0))
	got, err := session.Load(t.Context(), "bytes", st, "")
	require.NoError(t, err)
	assert.Equal(t, "bytes", got.ID)

	down := errors.New("down")
	faulty := storagetest.NewFaulty(st)
	faulty.FailAll(down)
	_, err = session.Load(t.Context(), "bytes", faulty, "")
	assert.ErrorIs(t, err, down)
	assert.NotErrorIs(t, err, session.ErrSessionNotFound)
}

func TestSessionStorage_WriteFailure(t *testing.T) {
	down := errors.New("down")
	faulty := storagetest.NewFaulty(memory.NewStorage())
	faulty.FailAll(down)
	s := session.NewSession("u", faulty, "")

	assert.ErrorIs(t, s.Set(t.Context(), "k", "v"), down)
	assert.ErrorIs(t, s.Set(t.Context(), "k", "v", time.Minute), down)
	assert.ErrorIs(t, s.Destroy(t.Context()), down)
	assert.ErrorIs(t, s.Renew(t.Context(), time.Minute), down)
}
