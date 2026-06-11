package cert

import (
	"crypto/x509"
	"testing"
)

func TestSignHostCert_NumericSubdomain(t *testing.T) {
	dir := t.TempDir()
	a, err := NewAuthority(dir, "Test CA")
	if err != nil {
		t.Fatal(err)
	}

	host := "8s3v6b.captcha-open.aliyuncs.com"
	cert, _, err := a.signHostCert(host)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != host {
		t.Fatalf("expected DNSNames [%s], got %v", host, cert.DNSNames)
	}

	cfg, err := a.ServerTLSConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Certificates) == 0 {
		t.Fatal("no certificate")
	}
	parsed, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !hostCertValidFor(cfg.Certificates[0], host) {
		t.Fatalf("cert invalid for %s, DNSNames=%v", host, parsed.DNSNames)
	}
}
