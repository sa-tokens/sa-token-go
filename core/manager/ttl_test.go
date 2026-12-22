package manager

import (
	"testing"

	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sentinels are the same on every driver; the conformance suite checks the
// drivers themselves.
// 哨兵值在所有驱动上一致；驱动本身由一致性套件检查。
func TestGetDisableTime_Sentinels(t *testing.T) {
	m, _ := newCharManager(t, nil)

	require.NoError(t, m.Disable(t.Context(), "forever", 0))
	secs, err := m.GetDisableTime(t.Context(), "forever")
	require.NoError(t, err)
	assert.EqualValues(t, -1, secs)

	secs, err = m.GetDisableTime(t.Context(), "nobody")
	assert.ErrorIs(t, err, adapter.ErrNotFound)
	assert.EqualValues(t, -2, secs)
}
