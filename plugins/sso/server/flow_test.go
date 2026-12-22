package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/sa-tokens/sa-token-go/plugins/sso/client"
	"github.com/sa-tokens/sa-token-go/plugins/sso/common"
)

const flowSecret = "0123456789abcdef0123456789abcdef"

// The signed call the client makes is accepted once and only once.
// 客户端发出的签名调用只被接受一次。
func TestSignedCheckTicketFlow(t *testing.T) {
	tpl := serverTpl(t)
	tpl.cfg.SecretKey = flowSecret
	proc := NewProcessor(tpl)
	var sent url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sent = r.PostForm
		_, v, err := proc.Dispatch(form{path: r.URL.Path, method: r.Method, values: r.PostForm})
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	defer srv.Close()

	ticket, err := tpl.CreateTicketAndSave(t.Context(), "cli", "u", "tk")
	if err != nil {
		t.Fatalf("CreateTicketAndSave() error = %v", err)
	}
	ct := client.NewTemplate(&client.Config{ServerURL: srv.URL, ClientID: "cli", SecretKey: flowSecret})
	loginID, err := ct.CheckTicket(ticket, "")
	if err != nil || loginID != "u" {
		t.Fatalf("CheckTicket() = %q, %v", loginID, err)
	}
	if err := post(t, tpl, "/sso/checkTicket", sent); err == nil {
		t.Error("a replayed request was accepted")
	}
}

// A signature made for one action is useless for another, and a value holding
// "&" is not read as two parameters.
// 为某个动作生成的签名不能用于别的动作；含 "&" 的值不会被读成两个参数。
func TestSecurity_S9_SignatureIsUnambiguous(t *testing.T) {
	signed := common.SignForm(flowSecret, common.ActionLogoutCall, map[string]string{"loginId": "u"})
	tpl := serverTpl(t)
	tpl.cfg.SecretKey = flowSecret
	if err := post(t, tpl, "/sso/signout", signed); err == nil {
		t.Error("a logoutCall signature was accepted by signout")
	}
	a := common.HMACSign(flowSecret, map[string]string{"a": "1&b=2"})
	b := common.HMACSign(flowSecret, map[string]string{"a": "1", "b": "2"})
	if a == b {
		t.Error("different parameter sets share a signature")
	}
}
