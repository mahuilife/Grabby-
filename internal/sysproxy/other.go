//go:build !windows

package sysproxy

import "fmt"

// Snapshot 系统代理快照。
type Snapshot struct {
	Enabled  bool
	Server   string
	Override string
}

// Windows 非 Windows 占位实现。
type Windows struct{}

func IsWindows() bool { return false }

func (w *Windows) ReadCurrent() (Snapshot, error) {
	return Snapshot{}, fmt.Errorf("当前系统非 Windows")
}

func (w *Windows) Enable(host string, port int) error {
	return fmt.Errorf("当前系统非 Windows，无法自动设置代理")
}

func (w *Windows) Restore() {}

func ReadCurrent() (Snapshot, error) {
	return Snapshot{}, fmt.Errorf("当前系统非 Windows")
}

func IsLocalGrabbyProxy(Snapshot) bool { return false }

func IsLocalProxyServer(string) bool { return false }

func ForceDisable() error {
	return fmt.Errorf("当前系统非 Windows")
}
