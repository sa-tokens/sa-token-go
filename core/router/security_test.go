package router

import "testing"

func TestSecurity_S11_PathRulesMatchSegments(t *testing.T) {
	include, exclude := []string{"/**"}, []string{"/public/**"}
	for _, path := range []string{"/publicadmin", "/public/../admin", "/public/./../admin", "//admin"} {
		if !NeedAuth(path, include, exclude) {
			t.Errorf("%q is not protected", path)
		}
	}
	// Some routers ignore case and trailing slashes | 有的框架忽略大小写和结尾斜杠
	for _, path := range []string{"/admin/", "/Admin", "/ADMIN/"} {
		if !NeedAuth(path, []string{"/admin"}, nil) {
			t.Errorf("%q is not protected", path)
		}
	}
	for _, path := range []string{"/public", "/public/", "/public/a/b"} {
		if NeedAuth(path, include, exclude) {
			t.Errorf("%q should be excluded", path)
		}
	}
	for _, path := range []string{"/api/x", "//api/x", "/a/../api/x", "/api"} {
		if !NeedAuth(path, []string{"/api/**"}, nil) {
			t.Errorf("%q is not protected", path)
		}
	}
}
