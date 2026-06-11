package capture

import "testing"

func TestAuthDedup_SkipRepeatedAcrossRequests(t *testing.T) {
	d := NewAuthDedup()
	token := "Bearer eyJ-test-token"
	fields1 := []AuthField{{Label: "Authorization", Value: token}}
	fields2 := []AuthField{{Label: "Authorization", Value: token}}

	if !d.Accept("heytea.com", fields1) {
		t.Fatal("first capture should be accepted")
	}
	if d.Accept("heytea.com", fields2) {
		t.Fatal("second capture with same token should be rejected")
	}
}

func TestAuthDedup_AcceptNewToken(t *testing.T) {
	d := NewAuthDedup()
	if !d.Accept("a.com", []AuthField{{Label: "Authorization", Value: "token-a"}}) {
		t.Fatal("first token should be accepted")
	}
	if !d.Accept("a.com", []AuthField{{Label: "Authorization", Value: "token-b"}}) {
		t.Fatal("new token should be accepted")
	}
}

func TestAuthDedup_Reset(t *testing.T) {
	d := NewAuthDedup()
	fields := []AuthField{{Label: "Authorization", Value: "same"}}
	d.Accept("a.com", fields)
	d.Reset()
	if !d.Accept("a.com", fields) {
		t.Fatal("same token after reset should be accepted again")
	}
}

func TestAuthDedup_CookieSameSession(t *testing.T) {
	d := NewAuthDedup()
	c1 := "session=abc; uid=1; _ga=track1"
	c2 := "uid=1; session=abc; _ga=track2; _gid=xx"
	f1 := []AuthField{{Label: "Cookie", Value: c1}}
	f2 := []AuthField{{Label: "Cookie", Value: c2}}
	if !d.Accept("shop.com", f1) {
		t.Fatal("first cookie should be accepted")
	}
	if d.Accept("shop.com", f2) {
		t.Fatal("cookie with same session keys should be deduped")
	}
}

func TestAuthDedup_CookieDifferentSite(t *testing.T) {
	d := NewAuthDedup()
	fields := []AuthField{{Label: "Cookie", Value: "session=abc"}}
	if !d.Accept("a.com", fields) {
		t.Fatal("first should be accepted")
	}
	if !d.Accept("b.com", fields) {
		t.Fatal("same cookie value on different sites should both show")
	}
}
