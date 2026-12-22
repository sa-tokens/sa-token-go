package utils

import (
	"net/url"
	"path"
	"strings"
)

// MatchRedirectURL reports whether target is covered by one of the
// comma-separated patterns. Nothing is allowed by default, and there is no
// match-everything pattern.
//
// A pattern is an absolute http(s) URL. Scheme and host, port included, must be
// equal. A trailing "*" allows the path and whatever lies below it, by whole
// segments; without it the path must be equal and the query of target is
// ignored, unless the pattern has a query of its own, which then must match too.
//
// MatchRedirectURL 判断 target 是否被某个逗号分隔的模式覆盖。默认全部拒绝，也没有“匹配一切”的写法。
//
// 模式是绝对的 http(s) URL，协议与主机（含端口）必须一致。结尾的 "*" 允许该路径及其下级（按完整路径段）；
// 不带 "*" 时路径必须相等，target 的查询参数忽略；模式自带查询参数时则查询也必须一致。
func MatchRedirectURL(patterns, target string) bool {
	got, ok := parseRedirect(target)
	if !ok {
		return false
	}
	for pattern := range strings.SplitSeq(patterns, ",") {
		base, wildcard := strings.CutSuffix(strings.TrimSpace(pattern), "*")
		want, ok := parseRedirect(base)
		if !ok || !strings.EqualFold(want.Scheme, got.Scheme) || !strings.EqualFold(want.Host, got.Host) {
			continue
		}
		wantPath, gotPath := trimSlash(want.Path), trimSlash(got.Path)
		switch {
		case wildcard:
			if gotPath == wantPath || strings.HasPrefix(gotPath, strings.TrimSuffix(wantPath, "/")+"/") {
				return true
			}
		case gotPath == wantPath && (want.RawQuery == "" || want.RawQuery == got.RawQuery):
			return true
		}
	}
	return false
}

// parseRedirect accepts only URLs that cannot be read two ways: absolute http(s),
// no user info, no backslash and no dot segments.
// parseRedirect 只接受无歧义的 URL：绝对 http(s)、不含用户信息、反斜杠和点号路径段。
func parseRedirect(raw string) (*url.URL, bool) {
	if strings.ContainsAny(raw, "\\\r\n\t") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" {
		return nil, false
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return nil, false
	}
	if u.Path != "" && trimSlash(path.Clean(u.Path)) != trimSlash(u.Path) {
		return nil, false
	}
	return u, true
}

// trimSlash normalises a path to start at the root without a trailing slash.
// trimSlash 把路径规整为以根开头、不带结尾斜杠。
func trimSlash(p string) string {
	return "/" + strings.Trim(p, "/")
}
