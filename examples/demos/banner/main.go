package main

import (
	"github.com/sa-tokens/sa-token-go/core/banner"
	"github.com/sa-tokens/sa-token-go/core/config"
)

func main() {
	// 1. 打印基础 Banner
	banner.Print()

	// 2. 打印带完整配置的 Banner
	cfg := config.DefaultConfig()
	banner.PrintWithConfig(cfg)

	// 3. 打印 JWT 配置的 Banner
	jwtCfg := &config.Config{
		TokenName:              "jwt-token",
		Timeout:                86400, // 24小时
		ActiveTimeout:          -1,
		IsConcurrent:           true,
		IsShare:                false,
		MaxLoginCount:          5,
		IsReadQuery:            false,
		IsReadHeader:           true,
		IsReadCookie:           true,
		TokenStyle:             config.TokenStyleJWT,
		DataRefreshPeriod:      -1,
		TokenSessionCheckLogin: true,
		AutoRenew:              true,
		JwtSecretKey:           "change-me-to-a-random-32-byte-key",
		IsLog:                  true,
		IsPrintBanner:          true,
		CookieConfig: &config.CookieConfig{
			Domain:   "example.com",
			Path:     "/api",
			Secure:   true,
			HttpOnly: true,
			SameSite: config.SameSiteStrict,
			MaxAge:   7200,
		},
	}

	banner.PrintWithConfig(jwtCfg)
}
