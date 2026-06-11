//go:build !windows

package cert

import "fmt"

// InstallResult CA 安装结果。
type InstallResult struct {
	Success          bool
	AlreadyInstalled bool
	Message          string
	Detail           string
}

var caSubject = "Grabby MITM CA"

func SetCaSubject(subject string) {
	if subject != "" {
		caSubject = subject
	}
}

func CaSubject() string {
	return caSubject
}

func IsWindows() bool {
	return false
}

func IsCaInstalled(caCrt string) bool {
	return false
}

func InstallToUserRoot(caCrt string) InstallResult {
	return InstallResult{Message: "非 Windows 请手动安装 ca.crt"}
}

func OpenInstallWizard(caCrt string) error {
	return fmt.Errorf("非 Windows 请手动安装: %s", caCrt)
}
