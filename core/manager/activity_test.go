package manager

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/sa-tokens/sa-token-go/core/config"
	"github.com/sa-tokens/sa-token-go/core/errs"
)

// The last-active time lives apart from the token record, follows its lifetime
// and drives the active timeout.
// 最后活跃时间与 Token 记录分开存放，有效期跟随 Token，并用于活跃超时判断。
func TestLastActiveTime(t *testing.T) {
	m, storage := newReviewManager(t, func(c *config.Config) { c.ActiveTimeout, c.Timeout = 60, 3600 })
	token := mustLogin(t, m, "web")
	key := m.prefix + "active:" + token

	old := time.Now().Unix() - 600
	record := `{"loginId":"u","device":"web","createTime":` + strconv.FormatInt(old, 10) +
		`,"activeTime":` + strconv.FormatInt(old, 10) + `}`
	if err := storage.Set(t.Context(), m.prefix+"token:"+token, record, time.Hour); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if err := m.CheckActiveTimeout(t.Context(), token); !errors.Is(err, errs.ErrActiveTimeout) {
		t.Fatalf("CheckActiveTimeout() of an idle token = %v", err)
	}

	if err := m.UpdateLastActiveToNow(t.Context(), token); err != nil {
		t.Fatalf("UpdateLastActiveToNow() error = %v", err)
	}
	if err := m.CheckActiveTimeout(t.Context(), token); err != nil {
		t.Errorf("CheckActiveTimeout() after activity = %v", err)
	}
	info, err := m.GetTokenInfo(t.Context(), token)
	if err != nil || info.ActiveTime <= old {
		t.Errorf("GetTokenInfo().ActiveTime = %v, %v; want the new time", info, err)
	}

	if err := m.RenewTimeout(t.Context(), token, 7200); err != nil {
		t.Fatalf("RenewTimeout() error = %v", err)
	}
	if ttl, err := storage.TTL(t.Context(), key); err != nil || ttl < 90*time.Minute {
		t.Errorf("activity TTL = %v, %v; want it renewed with the token", ttl, err)
	}

	if err := m.LogoutByToken(t.Context(), token); err != nil {
		t.Fatalf("LogoutByToken() error = %v", err)
	}
	if _, err := storage.Get(t.Context(), key); err == nil {
		t.Error("the activity key outlived the logout")
	}
}
