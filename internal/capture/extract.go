package capture

import (
	"encoding/json"
	"net/url"
	"strings"
)

// AuthField 一条提取出的认证信息。
type AuthField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

var authHeaderKeys = []struct {
	Key   string
	Label string
}{
	{"authorization", "Authorization"},
	{"token", "Token"},
	{"x-auth-token", "X-Auth-Token"},
	{"x-access-token", "X-Access-Token"},
	{"x-token", "X-Token"},
	{"x-session-token", "X-Session-Token"},
	{"x-session-id", "X-Session-Id"},
	{"access-token", "Access-Token"},
	{"sessionid", "SessionId"},
	{"session-id", "Session-Id"},
}

var bodyTokenKeys = []string{
	"token", "access_token", "accessToken", "auth_token", "authToken",
	"authorization", "session", "sessionId", "session_id", "sessionid",
	"jwt", "id_token", "refresh_token", "openid", "unionid", "ticket",
}

var cookiePathHints = []string{
	"order", "orders", "my-order", "myorder", "my_order",
	"profile", "user", "usercenter", "user-center", "user_center",
	"personal", "mine", "account", "member", "center", "wallet",
	"cart", "home", "index", "login", "membercenter",
}

// IsCookieRelevantPath 判断路径是否像订单/个人中心等浏览器页面。
func IsCookieRelevantPath(path string) bool {
	lower := strings.ToLower(path)
	for _, hint := range cookiePathHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// ExtractAuthInfo 从抓包事件中提取 Authorization、Token、Cookie 等信息。
func ExtractAuthInfo(ev Event) []AuthField {
	var fields []AuthField
	seenLabel := make(map[string]bool)
	seenValue := make(map[string]bool)

	add := func(label, value string) {
		value = strings.TrimSpace(value)
		if value == "" || seenLabel[label] {
			return
		}
		key := NormalizeAuthValue(value)
		if seenValue[key] {
			return
		}
		seenLabel[label] = true
		seenValue[key] = true
		fields = append(fields, AuthField{Label: label, Value: value})
	}

	headers := parseHeaderMap(ev.RequestHeaders)
	hasTokenHeader := false

	for _, item := range authHeaderKeys {
		if val, ok := headers[item.Key]; ok && val != "" {
			add(item.Label, val)
			hasTokenHeader = true
		}
	}

	before := len(fields)
	extractJSONFields(ev.RequestBody, "Body", add)
	extractQueryTokens(ev.Path, add)
	if len(fields) > before {
		hasTokenHeader = true
	}

	// 已有 Authorization/Token 时不提取 Cookie；无 Token 时从相关页面提取
	cookie, hasCookie := headers["cookie"]
	if !hasTokenHeader && hasCookie && IsCookieRelevantPath(ev.Path) {
		add("Cookie", cookie)
	}

	return fields
}

// NormalizeAuthValue 归一化认证值用于跨请求去重比较。
func NormalizeAuthValue(value string) string {
	v := strings.TrimSpace(value)
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return v
}

func isMiniProgram(ev Event) bool {
	headers := parseHeaderMap(ev.RequestHeaders)
	ref := strings.ToLower(headers["referer"])
	ua := strings.ToLower(headers["user-agent"])
	return strings.Contains(ref, "servicewechat.com") ||
		strings.Contains(ua, "miniprogram") ||
		strings.Contains(ua, "micromessenger")
}

func parseHeaderMap(headerText string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(headerText, "\r\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		m[key] = val
	}
	return m
}

func extractJSONFields(body, prefix string, add func(string, string)) {
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "{") && !strings.HasPrefix(body, "[") {
		return
	}
	var data any
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return
	}
	walkJSON(data, prefix, add, 0)
}

func walkJSON(v any, prefix string, add func(string, string), depth int) {
	if depth > 2 {
		return
	}
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lower := strings.ToLower(k)
			if isTokenKey(lower) {
				if s := jsonValueToString(val); s != "" {
					label := prefix + "." + k
					if prefix == "Body" {
						label = "Body." + k
					}
					add(label, s)
				}
			}
			if depth < 2 {
				next := prefix
				if prefix == "Body" {
					next = "Body"
				}
				walkJSON(val, next+"."+k, add, depth+1)
			}
		}
	}
}

func isTokenKey(key string) bool {
	for _, k := range bodyTokenKeys {
		if key == strings.ToLower(k) {
			return true
		}
	}
	return strings.Contains(key, "token") || strings.Contains(key, "session") || key == "authorization"
}

func jsonValueToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64, bool:
		b, _ := json.Marshal(x)
		return string(b)
	default:
		return ""
	}
}

func extractQueryTokens(rawPath string, add func(string, string)) {
	path := rawPath
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[i+1:]
	} else {
		return
	}
	vals, err := url.ParseQuery(path)
	if err != nil {
		return
	}
	for k, vs := range vals {
		if len(vs) == 0 {
			continue
		}
		if isTokenKey(strings.ToLower(k)) {
			add("Query."+k, vs[0])
		}
	}
}
