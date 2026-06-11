//go:build windows

package cert

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

// InstallResult CA 安装结果。
type InstallResult struct {
	Success          bool
	AlreadyInstalled bool
	Message          string
	Detail           string
}

var caSubject = "Grabby MITM CA"

// SetCaSubject 设置 CA 证书主题名，用于检测是否已安装。
func SetCaSubject(subject string) {
	if subject != "" {
		caSubject = subject
	}
}

// CaSubject 返回当前 CA 主题名。
func CaSubject() string {
	return caSubject
}

// IsWindows 当前是否为 Windows。
func IsWindows() bool {
	return true
}

// IsCaInstalled 检测 CA 是否已安装到用户根证书存储。
func IsCaInstalled(caCrt string) bool {
	if caCrt == "" {
		return false
	}
	if _, err := os.Stat(caCrt); err != nil {
		return false
	}
	store, err := execCertutil("-store", "-user", "Root")
	if err != nil {
		return false
	}
	if strings.Contains(store, caSubject) {
		return true
	}
	hash, err := execCertutil("-hashfile", caCrt, "SHA1")
	if err != nil {
		return false
	}
	sha1 := parseSHA1(hash)
	if sha1 != "" && strings.Contains(strings.ToUpper(store), strings.ToUpper(sha1)) {
		return true
	}
	return false
}

// InstallToUserRoot 安装 CA 到当前用户受信任根证书。
func InstallToUserRoot(caCrt string) InstallResult {
	r := InstallResult{}
	if _, err := os.Stat(caCrt); err != nil {
		r.Message = "找不到 ca.crt"
		return r
	}
	if IsCaInstalled(caCrt) {
		r.Success = true
		r.AlreadyInstalled = true
		r.Message = "CA 已在受信任根证书中"
		return r
	}
	out, err := execCertutil("-addstore", "-user", "Root", caCrt)
	r.Detail = strings.TrimSpace(out)
	if err != nil {
		r.Message = "静默安装失败: " + err.Error()
		return r
	}
	if IsCaInstalled(caCrt) {
		r.Success = true
		r.Message = "CA 已安装到当前用户受信任根证书"
		return r
	}
	if strings.Contains(out, "已添加") || strings.Contains(strings.ToLower(out), "added") || strings.Contains(out, "成功") {
		r.Success = true
		r.Message = "certutil 报告安装成功"
		return r
	}
	r.Message = "certutil 未确认安装成功"
	return r
}

// OpenInstallWizard 打开 Windows 证书安装向导。
func OpenInstallWizard(caCrt string) error {
	if _, err := os.Stat(caCrt); err != nil {
		return fmt.Errorf("找不到 ca.crt: %s", caCrt)
	}
	cmd := exec.Command("rundll32.exe", "cryptext.dll,CryptExtAddCER", caCrt)
	if err := cmd.Start(); err != nil {
		cmd = exec.Command("cmd", "/c", "start", "", caCrt)
		return cmd.Start()
	}
	return nil
}

func execCertutil(args ...string) (string, error) {
	cmd := exec.Command("certutil", args...)
	out, err := cmd.CombinedOutput()
	text := decodeGBK(out)
	if err != nil {
		return text, fmt.Errorf("certutil 失败: %s", strings.TrimSpace(text))
	}
	return text, nil
}

func parseSHA1(hashOut string) string {
	for _, line := range strings.Split(hashOut, "\n") {
		line = strings.TrimSpace(line)
		if len(line) == 40 {
			ok := true
			for _, c := range line {
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					ok = false
					break
				}
			}
			if ok {
				return line
			}
		}
	}
	return ""
}

func decodeGBK(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if utf8.Valid(data) {
		return string(data)
	}
	if s, ok := multiByteToUTF8(data, 936); ok {
		return s
	}
	return string(data)
}

// multiByteToUTF8 将 Windows 代码页字节串转为 UTF-8（936 = GBK）。
func multiByteToUTF8(data []byte, codePage uint32) (string, bool) {
	if len(data) == 0 {
		return "", true
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("MultiByteToWideChar")

	n, _, err := proc.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		0,
		0,
	)
	if n == 0 {
		return "", false
	}
	utf16 := make([]uint16, n)
	r, _, err := proc.Call(
		uintptr(codePage),
		0,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(n),
	)
	if r == 0 {
		_ = err
		return "", false
	}
	return syscall.UTF16ToString(utf16), true
}
