package server

import (
	"errors"
	"testing"

	core "github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/adapter/storagetest"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tplOn(t *testing.T, st adapter.Storage) *Template {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.KeyPrefix = "p:"
	cfg.IsPrintBanner = false
	m := manager.NewManager(st, cfg)
	t.Cleanup(m.CloseManager)
	return NewTemplate(m, &Config{TicketTimeout: 300, Clients: map[string]*ClientCfg{"cli": {ClientID: "cli"}}})
}

func TestTicketStorage_KeysAndRoundTrip(t *testing.T) {
	st := memory.NewStorage()
	tpl := tplOn(t, st)

	ticket, err := tpl.CreateTicketAndSave(t.Context(), "cli", "u", "tv")
	require.NoError(t, err)
	assert.True(t, storagetest.Has(st, "p:sso:ticket:"+ticket))
	assert.True(t, storagetest.Has(st, "p:sso:ticketIdx:cli:u"))

	_, err = tpl.CheckTicketAndDelete(t.Context(), ticket, "other")
	assert.ErrorIs(t, err, core.ErrSsoTicketClientMismatch)

	got, err := tpl.CheckTicketAndDelete(t.Context(), ticket, "cli")
	require.NoError(t, err)
	assert.Equal(t, &TicketModel{Ticket: ticket, Client: "cli", LoginID: "u", TokenValue: "tv"}, got)
	assert.False(t, storagetest.Has(st, "p:sso:ticket:"+ticket))
	assert.False(t, storagetest.Has(st, "p:sso:ticketIdx:cli:u"))
}

func TestTicketStorage_Errors(t *testing.T) {
	st := memory.NewStorage()
	f := storagetest.NewFaulty(st)
	tpl := tplOn(t, f)

	require.NoError(t, st.Set(t.Context(), "p:sso:ticket:x", "{", 0))
	_, err := tpl.CheckTicketAndDelete(t.Context(), "x", "*")
	assert.Equal(t, core.ErrSsoInvalidTicket, err)

	_, err = tpl.CheckTicketAndDelete(t.Context(), "none", "cli")
	assert.Equal(t, core.ErrSsoInvalidTicket, err)

	down := errors.New("down")
	f.FailAll(down)
	_, err = tpl.CheckTicketAndDelete(t.Context(), "x", "cli")
	assert.Equal(t, core.ErrSsoInvalidTicket, err)
	_, err = tpl.CreateTicketAndSave(t.Context(), "cli", "u", "")
	assert.ErrorIs(t, err, down)
}
