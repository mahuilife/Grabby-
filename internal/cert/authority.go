package cert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caStorePass  = "mitm1234"
	hostStorePass = "changeit"
)

// Authority MITM 证书颁发机构，为每个域名动态签发证书。
type Authority struct {
	certDir      string
	caCommonName string
	caCert       *x509.Certificate
	caKey        *rsa.PrivateKey
	caCertPEM    []byte
	hostContexts sync.Map // hostname -> *tls.Config
}

// NewAuthority 创建或加载 CA，certDir 下会生成 ca.crt / ca.key。
func NewAuthority(certDir, caCommonName string) (*Authority, error) {
	if caCommonName == "" {
		caCommonName = "Grabby MITM CA"
	}
	if err := os.MkdirAll(certDir, 0755); err != nil {
		return nil, err
	}

	a := &Authority{
		certDir:      certDir,
		caCommonName: caCommonName,
	}

	caCertPath := filepath.Join(certDir, "ca.crt")
	caKeyPath := filepath.Join(certDir, "ca.key")

	if fileExists(caCertPath) && fileExists(caKeyPath) {
		if err := a.loadCA(caCertPath, caKeyPath); err != nil {
			return nil, fmt.Errorf("加载 CA: %w", err)
		}
	} else {
		if err := a.generateCA(caCertPath, caKeyPath); err != nil {
			return nil, fmt.Errorf("生成 CA: %w", err)
		}
	}
	return a, nil
}

func (a *Authority) CaCommonName() string {
	return a.caCommonName
}

func (a *Authority) CaCertFile() string {
	return filepath.Join(a.certDir, "ca.crt")
}

func (a *Authority) loadCA(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("无法解析 CA 证书")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return fmt.Errorf("无法解析 CA 私钥")
	}
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		key, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return err
		}
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return fmt.Errorf("CA 私钥非 RSA")
	}

	a.caCert = cert
	a.caKey = rsaKey
	a.caCertPEM = certPEM
	return nil
}

func (a *Authority) generateCA(certPath, keyPath string) error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   a.caCommonName,
			Organization: []string{"Grabby Local"},
			Country:      []string{"CN"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	a.caCert = cert
	a.caKey = key
	a.caCertPEM = certPEM
	return nil
}

// ServerTLSConfig 返回面向客户端的 TLS 配置（模拟目标域名）。
func (a *Authority) ServerTLSConfig(hostname string) (*tls.Config, error) {
	safeHost := sanitizeHost(hostname)
	if v, ok := a.hostContexts.Load(safeHost); ok {
		cfg := v.(*tls.Config)
		if len(cfg.Certificates) > 0 && hostCertValidFor(cfg.Certificates[0], hostname) {
			return cfg, nil
		}
		a.hostContexts.Delete(safeHost)
	}

	hostDir := filepath.Join(a.certDir, "hosts")
	if err := os.MkdirAll(hostDir, 0755); err != nil {
		return nil, err
	}

	hostCertPath := filepath.Join(hostDir, safeHost+".crt")
	hostKeyPath := filepath.Join(hostDir, safeHost+".key")

	var cert tls.Certificate
	if fileExists(hostCertPath) && fileExists(hostKeyPath) {
		loaded, err := tls.LoadX509KeyPair(hostCertPath, hostKeyPath)
		if err != nil {
			return nil, err
		}
		if hostCertValidFor(loaded, hostname) {
			cert = loaded
		}
	}
	if len(cert.Certificate) == 0 {
		hostCert, hostKey, err := a.signHostCert(hostname)
		if err != nil {
			return nil, err
		}

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hostCert.Raw})
		keyDER, err := x509.MarshalPKCS8PrivateKey(hostKey)
		if err != nil {
			return nil, err
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

		if err := os.WriteFile(hostCertPath, certPEM, 0644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(hostKeyPath, keyPEM, 0600); err != nil {
			return nil, err
		}

		cert = tls.Certificate{
			Certificate: [][]byte{hostCert.Raw, a.caCert.Raw},
			PrivateKey:  hostKey,
		}
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	a.hostContexts.Store(safeHost, cfg)
	return cfg, nil
}

func (a *Authority) signHostCert(hostname string) (*x509.Certificate, *rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   hostname,
			Organization: []string{"Grabby MITM"},
			Country:      []string{"CN"},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if ip := net.ParseIP(hostname); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else if hostname != "" {
		// 必须写入 SAN；现代浏览器主要校验 DNSNames，不仅看 CN
		template.DNSNames = []string{hostname}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, a.caCert, &key.PublicKey, a.caKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func sanitizeHost(host string) string {
	var sb strings.Builder
	for _, c := range host {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			sb.WriteRune(c)
		} else {
			sb.WriteRune('_')
		}
	}
	return sb.String()
}

func hostCertValidFor(cert tls.Certificate, hostname string) bool {
	if len(cert.Certificate) == 0 {
		return false
	}
	x509Cert, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return false
	}
	if ip := net.ParseIP(hostname); ip != nil {
		for _, certIP := range x509Cert.IPAddresses {
			if certIP.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, name := range x509Cert.DNSNames {
		if strings.EqualFold(name, hostname) {
			return true
		}
	}
	return false
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ClientTLSConfig 返回连接上游服务器的 TLS 配置。
func ClientTLSConfig(nextProtos []string) *tls.Config {
	if nextProtos == nil {
		nextProtos = []string{"http/1.1"}
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // MITM 代理需信任任意上游
		MinVersion:         tls.VersionTLS12,
		NextProtos:         nextProtos,
	}
}

// 密码常量供外部引用（兼容 Java 版命名）。
var (
	CAStorePass  = caStorePass
	HostStorePass = hostStorePass
)
