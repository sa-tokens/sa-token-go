package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	core "github.com/sa-tokens/sa-token-go/core"
	"github.com/sa-tokens/sa-token-go/core/adapter"
	"github.com/sa-tokens/sa-token-go/core/manager"
	"github.com/sa-tokens/sa-token-go/core/session"
	"github.com/sa-tokens/sa-token-go/core/store"
	"github.com/sa-tokens/sa-token-go/core/utils"
	"github.com/sa-tokens/sa-token-go/plugins/sso/common"
)

const ssoClientInfoKey = "SSO_CLIENT_INFO_LIST"

// ClientCfg per-client SSO settings | 单 client 配置
type ClientCfg struct {
	ClientID string
	// AllowSloURL lists where this client's logout callback may point, in the
	// form of Config.AllowURL, which is used when it is empty.
	// AllowSloURL 限定该客户端注销回调的地址，写法同 Config.AllowURL；为空时使用后者。
	AllowSloURL string
}

// Config SSO server configuration | SSO 服务端配置
type Config struct {
	TicketTimeout int64
	// AllowURL lists the redirect targets, see utils.MatchRedirectURL. Empty
	// refuses every one.
	// AllowURL 是允许跳转的地址，规则见 utils.MatchRedirectURL；为空时全部拒绝。
	AllowURL string
	IsSlo    bool
	// SecretKey signs the calls between server and clients; without it
	// checkTicket and signout are refused.
	// SecretKey 用于服务端与客户端互相调用的签名；为空时 checkTicket 和 signout 被拒绝。
	SecretKey    string
	MaxRegClient int
	// Clients are the registered clients; no ticket is issued to any other.
	// Clients 是已注册的客户端，只向它们签发票据。
	Clients map[string]*ClientCfg
	// DenyPrivateCallback refuses logout callbacks into the local network.
	// DenyPrivateCallback 拒绝指向内网的注销回调。
	DenyPrivateCallback bool
	// Logger reports failures that do not fail the request; nil means slog.Default.
	// Logger 记录不会让请求失败的错误；nil 时用 slog.Default。
	Logger *slog.Logger
}

// ClientInfo SLO callback registration | SLO 回调注册信息
type ClientInfo struct {
	Client         string `json:"client"`
	SloCallbackURL string `json:"sloCallbackUrl"`
}

// TicketModel one-shot ticket | 一次性票据
type TicketModel struct {
	Ticket     string `json:"ticket"`
	Client     string `json:"client"`
	LoginID    string `json:"loginId"`
	TokenValue string `json:"tokenValue"`
}

// Template SSO server template | SSO 服务端模板
type Template struct {
	mgr    *manager.Manager
	cfg    *Config
	client *http.Client
	// notifying bounds the logout callbacks in flight | 限制同时进行的注销回调数量
	notifying chan struct{}
}

// maxNotifications is how many logout callbacks may run at once | 注销回调的最大并发数
const maxNotifications = 16

// NewTemplate constructs SSO server template | 构造模板
func NewTemplate(mgr *manager.Manager, cfg *Config) *Template {
	if cfg == nil {
		cfg = &Config{TicketTimeout: 300, MaxRegClient: -1}
	}
	return &Template{
		mgr:       mgr,
		cfg:       cfg,
		client:    common.NewHTTPClient(cfg.DenyPrivateCallback),
		notifying: make(chan struct{}, maxNotifications),
	}
}

// ticketStore adds the configured key prefix | 添加配置的键前缀
func (t *Template) ticketStore() *store.Store {
	return store.New(t.mgr.GetStorage(), t.mgr.GetConfig().KeyPrefix)
}

func keyTicket(ticket string) string {
	return "sso:ticket:" + ticket
}

func keyTicketIndex(client, loginID string) string {
	return "sso:ticketIdx:" + client + ":" + loginID
}

// CheckRedirectURL validates redirect against AllowURL allow list | 校验 redirect 白名单
func (t *Template) CheckRedirectURL(target string) error {
	if utils.MatchRedirectURL(t.cfg.AllowURL, target) {
		return nil
	}
	return core.NewError(core.CodeBadRequest, "invalid sso redirect url", core.ErrSsoInvalidRedirect).
		WithContext("redirect", target)
}

// CheckClient ensures client is registered | 校验 client 已注册
func (t *Template) CheckClient(client string) error {
	if _, ok := t.cfg.Clients[client]; !ok {
		return core.ErrSsoClientNotRegistered
	}
	return nil
}

// claimNonce records a signed request's nonce and reports whether it is new.
// claimNonce 记录签名请求的随机串，返回是否首次出现。
func (t *Template) claimNonce(ctx context.Context, nonce string, ttl time.Duration) (bool, error) {
	return t.ticketStore().SetNX(ctx, "sso:nonce:"+nonce, "1", ttl)
}

// CreateTicketAndSave creates ticket + index | 创建票据
func (t *Template) CreateTicketAndSave(ctx context.Context, client, loginID, tokenValue string) (string, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return "", cancelled
	}
	if err := t.CheckClient(client); err != nil {
		return "", err
	}
	tk := utils.RandomString(64)
	tm := &TicketModel{Ticket: tk, Client: client, LoginID: loginID, TokenValue: tokenValue}
	ttl := time.Duration(t.cfg.TicketTimeout) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	st := t.ticketStore()
	if err := store.SetJSON(ctx, st, keyTicket(tk), tm, ttl); err != nil {
		return "", err
	}
	if err := st.Set(ctx, keyTicketIndex(client, loginID), tk, ttl); err != nil {
		return "", err
	}
	return tk, nil
}

// CheckTicketAndDelete validates and consumes ticket | 校验并消费票据
func (t *Template) CheckTicketAndDelete(ctx context.Context, ticket, client string) (*TicketModel, error) {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return nil, cancelled
	}
	st := t.ticketStore()
	// Any read or decode failure is an invalid ticket | 任何读取或解码失败都视为票据无效
	tm, err := store.GetJSON[TicketModel](ctx, st, keyTicket(ticket))
	if err != nil {
		return nil, core.ErrSsoInvalidTicket
	}
	if client != tm.Client {
		return nil, core.NewSsoTicketClientMismatchError(ticket, tm.Client, client)
	}
	// Taking the ticket is atomic, so of several concurrent checks only one wins.
	// 取走票据是原子操作，并发校验只有一个成功。
	switch _, err := st.GetDel(ctx, keyTicket(ticket)); {
	case errors.Is(err, adapter.ErrNotFound):
		return nil, core.ErrSsoInvalidTicket
	case err != nil:
		return nil, err
	}
	if err := st.Delete(ctx, keyTicketIndex(tm.Client, tm.LoginID)); err != nil {
		return nil, err
	}
	return &tm, nil
}

func getClientInfoList(sess *session.Session) []ClientInfo {
	raw, ok := sess.Get(ssoClientInfoKey)
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var list []ClientInfo
	if err := json.Unmarshal(b, &list); err != nil {
		return nil
	}
	return list
}

// RegisterSloCallback registers SLO callback URL on Account-Session | 注册 SLO 回调
func (t *Template) RegisterSloCallback(ctx context.Context, loginID, client, sloCallbackURL string) error {
	// The URL is where the server will later send a request, so it is limited to
	// what the client registered.
	// 服务端之后会向该地址发请求，因此只能是客户端登记过的地址。
	cc, ok := t.cfg.Clients[client]
	if !ok {
		return core.ErrSsoClientNotRegistered
	}
	allow := t.cfg.AllowURL
	if cc != nil && cc.AllowSloURL != "" {
		allow = cc.AllowSloURL
	}
	if !utils.MatchRedirectURL(allow, sloCallbackURL) {
		return core.ErrSsoInvalidRedirect
	}
	sess, err := t.mgr.GetSession(ctx, loginID)
	if err != nil {
		return err
	}
	info := ClientInfo{Client: client, SloCallbackURL: sloCallbackURL}
	list := getClientInfoList(sess)
	if slices.Contains(list, info) {
		return nil
	}
	list = append(list, info)
	if t.cfg.MaxRegClient > 0 && len(list) > t.cfg.MaxRegClient {
		evict := list[0]
		list = list[1:]
		t.notify(loginID, evict, true)
	}
	return sess.Set(ctx, ssoClientInfoKey, list)
}

// notify sends a logout callback in the background, waiting while too many are
// already running.
// notify 在后台发送注销回调；并发过多时先等待。
func (t *Template) notify(loginID string, ci ClientInfo, evict bool) {
	t.notifying <- struct{}{}
	go func() {
		defer func() { <-t.notifying }()
		t.notifyClientLogout(loginID, ci, evict)
	}()
}

func (t *Template) notifyClientLogout(loginID string, ci ClientInfo, evict bool) {
	if ci.SloCallbackURL == "" {
		return
	}
	if t.cfg.SecretKey == "" {
		return
	}
	form := common.SignForm(t.cfg.SecretKey, common.ActionLogoutCall, map[string]string{
		"loginId": loginID,
		"client":  ci.Client,
		"evict":   strconv.FormatBool(evict),
	})
	resp, err := t.client.PostForm(ci.SloCallbackURL, form)
	if err != nil {
		return
	}
	// The notification was delivered; draining only lets the connection be reused.
	// 通知已送达；读空正文只是为了复用连接，失败无影响。
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
}

// SsoLogout notifies clients and logs out locally | 单点注销
func (t *Template) SsoLogout(ctx context.Context, loginID string) error {
	// Once started, the writes must all happen | 一旦开始，写入必须全部完成
	ctx, cancelled := store.Detach(ctx)
	if cancelled != nil {
		return cancelled
	}
	sess, err := t.mgr.GetSession(ctx, loginID)
	if err != nil {
		return err
	}
	for _, ci := range getClientInfoList(sess) {
		t.notify(loginID, ci, false)
	}
	return common.LogoutAll(ctx, t.mgr, loginID)
}
