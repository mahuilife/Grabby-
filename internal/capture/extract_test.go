package capture

import "testing"

func TestExtractAuthInfo_MiniProgramHeaders(t *testing.T) {
	ev := Event{
		Method: "POST",
		Path:   "/api/user/info",
		RequestHeaders: "POST /api/user/info HTTP/1.1\r\n" +
			"Authorization: Bearer abc123\r\n" +
			"X-Auth-Token: xyz\r\n" +
			"Cookie: session=abc\r\n" +
			"Referer: https://servicewechat.com/wx123/page.html\r\n",
	}
	fields := ExtractAuthInfo(ev)
	if len(fields) < 2 {
		t.Fatalf("expected at least 2 fields, got %d", len(fields))
	}
	labels := map[string]bool{}
	for _, f := range fields {
		labels[f.Label] = true
	}
	if !labels["Authorization"] || !labels["X-Auth-Token"] {
		t.Fatalf("missing token headers: %+v", fields)
	}
	if labels["Cookie"] {
		t.Fatalf("should not extract Cookie when Authorization present: %+v", fields)
	}
}

func TestExtractAuthInfo_DedupeSameValue(t *testing.T) {
	token := "same-token-value"
	ev := Event{
		Method: "POST",
		Path:   "/api/login",
		RequestHeaders: "POST /api/login HTTP/1.1\r\n" +
			"Authorization: Bearer " + token + "\r\n" +
			"Token: " + token + "\r\n",
	}
	fields := ExtractAuthInfo(ev)
	if len(fields) != 1 {
		t.Fatalf("expected 1 field after dedupe, got %+v", fields)
	}
	if fields[0].Label != "Authorization" {
		t.Fatalf("expected Authorization kept, got %+v", fields)
	}
}

func TestExtractAuthInfo_BrowserCookieOnOrderPage(t *testing.T) {
	ev := Event{
		Method: "GET",
		Path:   "/my-order/list?page=1",
		RequestHeaders: "GET /my-order/list HTTP/1.1\r\n" +
			"Cookie: session=abc; uid=1\r\n" +
			"User-Agent: Mozilla/5.0 Chrome/120\r\n",
	}
	fields := ExtractAuthInfo(ev)
	if len(fields) != 1 || fields[0].Label != "Cookie" {
		t.Fatalf("expected Cookie only, got %+v", fields)
	}
}

func TestExtractAuthInfo_SkipCookieOnStaticAsset(t *testing.T) {
	ev := Event{
		Method: "GET",
		Path:   "/static/app.js",
		RequestHeaders: "GET /static/app.js HTTP/1.1\r\n" +
			"Cookie: session=abc\r\n",
	}
	fields := ExtractAuthInfo(ev)
	if len(fields) != 0 {
		t.Fatalf("expected no fields, got %+v", fields)
	}
}

func TestExtractAuthInfo_JSONBodyToken(t *testing.T) {
	ev := Event{
		Method: "POST",
		Path:   "/api/login",
		RequestHeaders: "POST /api/login HTTP/1.1\r\n" +
			"Content-Type: application/json\r\n",
		RequestBody: `{"username":"a","access_token":"tok123"}`,
	}
	fields := ExtractAuthInfo(ev)
	found := false
	for _, f := range fields {
		if f.Label == "Body.access_token" && f.Value == "tok123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected body token, got %+v", fields)
	}
}
