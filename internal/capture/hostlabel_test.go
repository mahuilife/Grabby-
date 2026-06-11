package capture

import "testing"

func TestResolveSource_Heytea(t *testing.T) {
	ev := Event{Host: "go.heytea.com"}
	source, domain := ResolveSource(ev)
	if source != "喜茶" || domain != "go.heytea.com" {
		t.Fatalf("got source=%q domain=%q", source, domain)
	}
}

func TestResolveSource_Unknown(t *testing.T) {
	ev := Event{Host: "api.unknown-site.com"}
	source, _ := ResolveSource(ev)
	if source != "" {
		t.Fatalf("expected empty source, got %q", source)
	}
}

func TestMainDomain(t *testing.T) {
	cases := map[string]string{
		"go.heytea.com":       "heytea.com",
		"api.heytea.com":      "heytea.com",
		"cdn.go.heytea.com":   "heytea.com",
		"heytea.com":          "heytea.com",
		"www.baidu.com":       "baidu.com",
		"api.example.co.uk":   "example.co.uk",
	}
	for host, want := range cases {
		if got := MainDomain(host); got != want {
			t.Fatalf("MainDomain(%q) = %q, want %q", host, got, want)
		}
	}
}
