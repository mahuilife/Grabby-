package capture

import "strings"

// 已知域名 → 应用/网站名称（子串匹配）。
var knownHostLabels = []struct {
	Pattern string
	Label   string
}{
	{"heytea.com", "喜茶"},
	{"luckincoffee", "瑞幸咖啡"},
	{"starbucks", "星巴克"},
	{"mcdonalds", "麦当劳"},
	{"kfc.com", "肯德基"},
	{"meituan.com", "美团"},
	{"ele.me", "饿了么"},
	{"jd.com", "京东"},
	{"taobao.com", "淘宝"},
	{"tmall.com", "天猫"},
	{"alipay.com", "支付宝"},
	{"douyin.com", "抖音"},
	{"pinduoduo.com", "拼多多"},
	{"weixin.qq.com", "微信"},
	{"wx.qq.com", "微信"},
	{"qq.com", "腾讯"},
	{"bilibili.com", "哔哩哔哩"},
	{"xiaohongshu.com", "小红书"},
	{"dianping.com", "大众点评"},
	{"ctrip.com", "携程"},
	{"12306.cn", "铁路12306"},
	{"netease", "网易"},
	{"baidu.com", "百度"},
}

var multiPartSuffix = map[string]bool{
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true,
	"co.uk": true, "com.au": true, "co.jp": true,
}

// MainDomain 提取主域名（合并二级子域）。
func MainDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	suffix := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if multiPartSuffix[suffix] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + suffix
	}
	return suffix
}

func resolveLabel(host string) string {
	lower := strings.ToLower(host)
	for _, item := range knownHostLabels {
		if strings.Contains(lower, item.Pattern) {
			return item.Label
		}
	}
	return ""
}

// ResolveSource 根据 Host 识别来源名称；未知时返回空字符串。
func ResolveSource(ev Event) (source, domain string) {
	domain = ev.Host
	if domain == "" {
		return "", ""
	}
	site := MainDomain(domain)
	if source = resolveLabel(site); source != "" {
		return source, domain
	}
	if source = resolveLabel(domain); source != "" {
		return source, domain
	}
	if isMiniProgram(ev) {
		return "微信小程序", domain
	}
	return "", domain
}
