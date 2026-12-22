package gozero

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/storage/memory"
)

func TestLogoutHandler_ByLoginID(t *testing.T) {
	st := memory.NewStorage()
	cfg := config.DefaultConfig()
	cfg.TokenName = "Authorization"
	cfg.IsReadHeader = true
	mgr := core.NewManager(st, cfg)
	p := NewPlugin(mgr)

	token, _ := mgr.Login(t.Context(), "user1")
	assert.True(t, mgr.IsLogin(t.Context(), token))

	chain := p.AuthMiddleware()(p.LogoutHandler)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Authorization", token)
	chain(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.False(t, mgr.IsLogin(t.Context(), token))
}
