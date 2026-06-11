//go:build windows

package sysproxy

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const regKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	regDword = regexp.MustCompile(`REG_DWORD\s+0x([0-9a-fA-F]+)`)
	regSz    = regexp.MustCompile(`REG_SZ\s+(.+)`)
)

// Snapshot 系统代理快照。
type Snapshot struct {
	Enabled  bool
	Server   string
	Override string
}

// Windows 系统 HTTP 代理管理。
type Windows struct {
	backup *Snapshot
}

// IsWindows 当前是否为 Windows。
func IsWindows() bool {
	return true
}

// ReadCurrent 读取当前系统代理设置。
func (w *Windows) ReadCurrent() (Snapshot, error) {
	s := Snapshot{}
	enable, err := readDword("ProxyEnable")
	if err != nil {
		return s, err
	}
	s.Enabled = enable == 1
	s.Server, _ = readString("ProxyServer")
	s.Override, _ = readString("ProxyOverride")
	return s, nil
}

// Enable 启用系统代理并备份原设置。
func (w *Windows) Enable(host string, port int) error {
	snap, err := w.ReadCurrent()
	if err != nil {
		return err
	}
	// 勿将上次遗留的 Grabby 代理当作原始设置备份
	if isGrabbyProxySnapshot(snap) {
		snap = Snapshot{Enabled: false, Server: "", Override: ""}
	}
	w.backup = &snap

	server := fmt.Sprintf("%s:%d", host, port)
	if err := regAdd("ProxyEnable", "REG_DWORD", "1"); err != nil {
		return err
	}
	if err := regAdd("ProxyServer", "REG_SZ", server); err != nil {
		return err
	}
	// 豁免本机地址，确保 Grabby 控制台在代理异常时仍可访问
	if err := regAdd("ProxyOverride", "REG_SZ", "127.0.0.1;localhost;<local>"); err != nil {
		return err
	}
	notifyProxyChanged()
	return nil
}

// Restore 恢复之前的系统代理设置。
func (w *Windows) Restore() {
	if w.backup == nil {
		return
	}
	b := *w.backup
	w.backup = nil
	if isGrabbyProxySnapshot(b) {
		_ = ForceDisable()
		return
	}
	if err := regAdd("ProxyEnable", "REG_DWORD", boolToDword(b.Enabled)); err == nil {
		if b.Server != "" {
			_ = regAdd("ProxyServer", "REG_SZ", b.Server)
		} else {
			_ = regDelete("ProxyServer")
		}
		if b.Override != "" {
			_ = regAdd("ProxyOverride", "REG_SZ", b.Override)
		} else {
			_ = regDelete("ProxyOverride")
		}
		notifyProxyChanged()
	}
}

func boolToDword(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func notifyProxyChanged() {
	script := `Add-Type @"
using System;
using System.Runtime.InteropServices;
public class WSP {
  [DllImport("wininet.dll", SetLastError = true)]
  public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);
}
"@
[WSP]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WSP]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`
	f, err := os.CreateTemp("", "grabby-proxy-*.ps1")
	if err != nil {
		return
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return
	}
	f.Close()
	_ = exec.Command("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path).Run()
}

func readDword(name string) (int, error) {
	out, err := execReg("query", regKey, "/v", name)
	if err != nil {
		return 0, err
	}
	m := regDword.FindStringSubmatch(out)
	if len(m) >= 2 {
		v, err := strconv.ParseInt(m[1], 16, 32)
		return int(v), err
	}
	return 0, nil
}

func readString(name string) (string, error) {
	out, err := execReg("query", regKey, "/v", name)
	if err != nil {
		return "", err
	}
	m := regSz.FindStringSubmatch(out)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1]), nil
	}
	return "", nil
}

func regAdd(name, typ, value string) error {
	_, err := execReg("add", regKey, "/v", name, "/t", typ, "/d", value, "/f")
	return err
}

func regDelete(name string) error {
	_, err := execReg("delete", regKey, "/v", name, "/f")
	return err
}

// ReadCurrent 读取当前系统代理（包级便捷方法）。
func ReadCurrent() (Snapshot, error) {
	return (&Windows{}).ReadCurrent()
}

// IsLocalProxyServer 判断是否为本机代理地址。
func IsLocalProxyServer(server string) bool {
	s := strings.ToLower(strings.TrimSpace(server))
	return strings.HasPrefix(s, "127.0.0.1:") || strings.HasPrefix(s, "localhost:")
}

func isGrabbyProxySnapshot(snap Snapshot) bool {
	return IsLocalGrabbyProxy(snap) || IsLocalProxyServer(snap.Server)
}

// IsLocalGrabbyProxy 判断系统代理是否指向本机（疑似 Grabby 遗留）。
func IsLocalGrabbyProxy(snap Snapshot) bool {
	if !snap.Enabled || snap.Server == "" {
		return false
	}
	return IsLocalProxyServer(snap.Server)
}

// ForceDisable 紧急关闭系统代理（无备份时使用）。
func ForceDisable() error {
	if err := regAdd("ProxyEnable", "REG_DWORD", "0"); err != nil {
		return err
	}
	notifyProxyChanged()
	return nil
}

func execReg(args ...string) (string, error) {
	cmd := exec.Command("reg", args...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		return text, fmt.Errorf("reg 失败: %s", strings.TrimSpace(text))
	}
	return text, nil
}
