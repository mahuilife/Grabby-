package capture

import (
	"fmt"
	"strings"
)

const lineMax = 160

var prefix = "Grabby"

// SetPrefix 设置日志前缀。
func SetPrefix(p string) {
	if p != "" {
		prefix = p
	}
}

// Prefix 返回当前日志前缀。
func Prefix() string {
	return prefix
}

// Log 输出普通日志。
func Log(msg string) {
	fmt.Printf("[%s] %s\n", prefix, msg)
}

// LogEvent 输出事件日志。
func LogEvent(msg string) {
	fmt.Printf("[%s][事件] %s\n", prefix, msg)
}

// Packet 输出抓包摘要。
func Packet(tag, host, method, path, reqBody, respStatus, respBody string) {
	fmt.Printf("[%s][%s] %s %s%s\n", prefix, tag, method, host, path)
	fmt.Printf("[%s]   请求体: %s\n", prefix, snippet(reqBody, 2))
	fmt.Printf("[%s]   响应: %s | %s\n", prefix, safe(respStatus), snippet(respBody, 2))
}

func snippet(text string, maxLines int) string {
	if text == "" {
		return "(空)"
	}
	t := strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(t, "\n")
	var sb strings.Builder
	n := 0
	for i := 0; i < len(lines) && n < maxLines; i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if n > 0 {
			sb.WriteString(" \\n ")
		}
		sb.WriteString(abbrev(line, lineMax))
		n++
	}
	if n == 0 {
		return abbrev(strings.TrimSpace(t), lineMax)
	}
	if len(lines) > maxLines {
		sb.WriteString(" ...")
	}
	return sb.String()
}

func abbrev(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func safe(s string) string {
	if s == "" {
		return ""
	}
	return s
}
