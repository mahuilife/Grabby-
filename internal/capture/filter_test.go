package capture

import "testing"

func TestIsStaticResource(t *testing.T) {
	static := []string{
		"/app.js",
		"/bundle/main.mjs?v=1",
		"/css/style.css",
		"/images/logo.png",
		"/static/fonts/icon.woff2",
		"/assets/img/banner.webp",
	}
	for _, p := range static {
		if !IsStaticResource(p) {
			t.Fatalf("expected static: %s", p)
		}
	}

	api := []string{
		"/api/user/info",
		"/api/service-account/gift-card/getUsablePrepaidCard",
		"/login",
		"/my-order/list",
	}
	for _, p := range api {
		if IsStaticResource(p) {
			t.Fatalf("expected api path: %s", p)
		}
	}
}
