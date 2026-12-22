package common

import (
	"errors"
	"net"
	"net/http"
	"syscall"
	"time"
)

// errPrivateAddress refuses a callback into the local network | 拒绝指向内网的回调
var errPrivateAddress = errors.New("sso: callback address is not public")

// NewHTTPClient returns the client used for SSO calls: bounded in time and never
// following a redirect. With denyPrivate it also refuses loopback, private and
// link-local addresses, checked after DNS resolution.
// NewHTTPClient 返回 SSO 调用使用的客户端：有超时、从不跟随重定向。denyPrivate 时还会在
// DNS 解析之后拒绝回环、私有和链路本地地址。
func NewHTTPClient(denyPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if denyPrivate {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return errPrivateAddress
			}
			return nil
		}
	}
	// An application may have replaced DefaultTransport | 应用可能替换过 DefaultTransport
	transport := &http.Transport{}
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = def.Clone()
	}
	transport.DialContext = dialer.DialContext
	if denyPrivate {
		// Behind a proxy the dial check would only see the proxy's address.
		// 经过代理时，拨号检查只能看到代理的地址。
		transport.Proxy = nil
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
