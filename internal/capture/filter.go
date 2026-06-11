package capture

import (
	"strings"
)

var staticExtensions = []string{
	".js", ".mjs", ".cjs", ".css", ".map",
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
	".woff", ".woff2", ".ttf", ".eot", ".otf",
	".mp3", ".mp4", ".webm", ".ogg", ".wav", ".avi", ".mov",
	".pdf", ".zip", ".gz", ".rar", ".7z",
}

var staticPathHints = []string{
	"/static/", "/assets/", "/asset/", "/images/", "/image/", "/img/",
	"/fonts/", "/font/", "/media/", "/uploads/", "/favicon",
}

// IsStaticResource 判断是否为图片、JS、CSS 等静态资源请求。
func IsStaticResource(path string) bool {
	if path == "" {
		return false
	}
	p := path
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	lower := strings.ToLower(strings.TrimSpace(p))
	if lower == "" {
		return false
	}
	for _, ext := range staticExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	for _, hint := range staticPathHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
