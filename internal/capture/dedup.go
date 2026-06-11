package capture

import (
	"sort"
	"strings"
	"sync"
)

// AuthDedup 跨请求认证信息去重。
type AuthDedup struct {
	mu   sync.Mutex
	seen map[string]bool
}

// NewAuthDedup 创建去重器。
func NewAuthDedup() *AuthDedup {
	return &AuthDedup{seen: make(map[string]bool)}
}

// Reset 清空已见记录（开始新一轮抓包时调用）。
func (d *AuthDedup) Reset() {
	d.mu.Lock()
	d.seen = make(map[string]bool)
	d.mu.Unlock()
}

// Accept 若存在新的认证值则记录并返回 true；全部为重复值则返回 false。
func (d *AuthDedup) Accept(site string, fields []AuthField) bool {
	if len(fields) == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	allSeen := true
	keys := make([]string, len(fields))
	for i, f := range fields {
		keys[i] = DedupKey(f.Label, f.Value, site)
		if !d.seen[keys[i]] {
			allSeen = false
		}
	}
	if allSeen {
		return false
	}
	for _, k := range keys {
		d.seen[k] = true
	}
	return true
}

// DedupKey 生成跨请求去重键（Cookie 会规范化排序，忽略无关字段变化）。
func DedupKey(label, value, site string) string {
	prefix := ""
	if site != "" {
		prefix = site + "|"
	}
	if label == "Cookie" {
		return prefix + "cookie|" + NormalizeCookieValue(value)
	}
	return prefix + strings.ToLower(label) + "|" + NormalizeAuthValue(value)
}

// NormalizeCookieValue 将 Cookie 规范化为稳定字符串，便于去重比较。
func NormalizeCookieValue(cookie string) string {
	cookie = strings.TrimSpace(cookie)
	if cookie == "" {
		return ""
	}
	parts := strings.Split(cookie, ";")
	all := make([]string, 0, len(parts))
	identity := make([]string, 0)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		all = append(all, lower)
		if idx := strings.IndexByte(p, '='); idx > 0 {
			name := strings.ToLower(strings.TrimSpace(p[:idx]))
			if isCookieIdentityKey(name) {
				identity = append(identity, lower)
			}
		}
	}
	if len(identity) > 0 {
		sort.Strings(identity)
		return strings.Join(identity, ";")
	}
	sort.Strings(all)
	return strings.Join(all, ";")
}

func isCookieIdentityKey(name string) bool {
	if strings.Contains(name, "session") || strings.Contains(name, "token") || strings.Contains(name, "auth") {
		return true
	}
	switch name {
	case "sid", "uid", "userid", "user_id", "login", "ticket", "sess", "jsessionid", "phpsessid":
		return true
	}
	return false
}
