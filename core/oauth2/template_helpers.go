package oauth2

import (
	"net/url"
	"slices"
)

func isHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

func containsStr(list []string, v string) bool {
	return slices.Contains(list, v)
}

func intersectStr(a, b []string) bool {
	for _, x := range a {
		if containsStr(b, x) {
			return true
		}
	}
	return false
}

func subtractStr(a, remove []string) []string {
	out := make([]string, 0, len(a))
rm:
	for _, x := range a {
		for _, r := range remove {
			if x == r {
				continue rm
			}
		}
		out = append(out, x)
	}
	return out
}
