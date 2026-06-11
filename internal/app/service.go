package app

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/grabby/grabby/internal/capture"
	"github.com/grabby/grabby/internal/cert"
	"github.com/grabby/grabby/internal/sysproxy"
)

const CAName = "Grabby MITM CA"

// AuthField 一条提取出的认证信息（供 UI 表格展示）。
type AuthField struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// LogLine 一条日志或抓包记录。
type LogLine struct {
	Kind    string            `json:"kind"`
	Time    string            `json:"time"`
	Title   string            `json:"title"`
	Detail  string            `json:"detail"`
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Host    string            `json:"host,omitempty"`
	Site    string            `json:"site,omitempty"`
	Source  string            `json:"source,omitempty"`
	Auth    []AuthField       `json:"auth,omitempty"`
	RawAuth map[string]string `json:"rawAuth,omitempty"`
}

// OnLogFunc UI 日志回调（可能从后台 goroutine 调用）。
type OnLogFunc func(line LogLine)

// Service Grabby 核心业务。
type Service struct {
	mu              sync.Mutex
	port            int
	certDir         string
	hostFilter      string
	mitmHostFilter  string
	pathFilter      string
	captureAll      bool
	autoSetProxy    bool
	authority       *cert.Authority
	proxy           *capture.Proxy
	winProxy        *sysproxy.Windows
	capturing       bool
	onLog           OnLogFunc
	authDedup       *capture.AuthDedup
}

// New 创建服务实例。
func New(certDir string, port int) (*Service, error) {
	capture.SetPrefix("Grabby")
	cert.SetCaSubject(CAName)

	authority, err := cert.NewAuthority(certDir, CAName)
	if err != nil {
		return nil, fmt.Errorf("初始化证书: %w", err)
	}

	return &Service{
		port:         port,
		certDir:      certDir,
		authority:    authority,
		captureAll:   false,
		autoSetProxy: true,
		authDedup:    capture.NewAuthDedup(),
	}, nil
}

func (s *Service) Port() int { return s.port }

func (s *Service) SetPort(port int) { s.port = port }

func (s *Service) SetHostFilter(v string) { s.hostFilter = v }

func (s *Service) SetMitmHostFilter(v string) { s.mitmHostFilter = v }

func (s *Service) SetPathFilter(v string) { s.pathFilter = v }

func (s *Service) SetCaptureAll(v bool) { s.captureAll = v }

func (s *Service) SetAutoSetProxy(v bool) { s.autoSetProxy = v }

func (s *Service) SetOnLog(fn OnLogFunc) { s.onLog = fn }

func (s *Service) CaCertPath() string { return s.authority.CaCertFile() }

func (s *Service) IsCaInstalled() bool {
	return cert.IsCaInstalled(s.authority.CaCertFile())
}

func (s *Service) IsCapturing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.capturing
}

func (s *Service) emit(kind, title, detail string) {
	if s.onLog == nil {
		return
	}
	s.onLog(LogLine{
		Kind:  kind,
		Time:  time.Now().Format("15:04:05"),
		Title: title,
		Detail: detail,
	})
}

func (s *Service) emitCapture(ev capture.Event, fields []capture.AuthField) {
	if s.onLog == nil || len(fields) == 0 {
		return
	}
	if !s.authDedup.Accept(capture.MainDomain(ev.Host), fields) {
		return
	}
	auth := make([]AuthField, len(fields))
	raw := make(map[string]string, len(fields))
	var detail strings.Builder
	for i, f := range fields {
		auth[i] = AuthField{Label: f.Label, Value: f.Value}
		raw[f.Label] = f.Value
		display := f.Value
		if len(display) > 300 {
			display = display[:300] + "..."
		}
		detail.WriteString(f.Label)
		detail.WriteString(": ")
		detail.WriteString(display)
		detail.WriteString("\n")
	}
	source, domain := capture.ResolveSource(ev)
	s.onLog(LogLine{
		Kind:    "capture",
		Time:    ev.Time.Format("15:04:05"),
		Title:   fmt.Sprintf("%s %s%s", ev.Method, domain, ev.Path),
		Detail:  strings.TrimSpace(detail.String()),
		Method:  ev.Method,
		Path:    ev.Path,
		Host:    domain,
		Site:    capture.MainDomain(domain),
		Source:  source,
		Auth:    auth,
		RawAuth: raw,
	})
}

// InstallCA 静默安装 CA。
func (s *Service) InstallCA() cert.InstallResult {
	r := cert.InstallToUserRoot(s.authority.CaCertFile())
	kind := "info"
	if !r.Success && !r.AlreadyInstalled {
		kind = "error"
	}
	msg := r.Message
	if r.Detail != "" {
		msg += "\n" + r.Detail
	}
	s.emit(kind, "安装证书", msg)
	return r
}

// OpenCAWizard 打开证书安装向导。
func (s *Service) OpenCAWizard() error {
	if err := cert.OpenInstallWizard(s.authority.CaCertFile()); err != nil {
		s.emit("error", "打开安装向导", err.Error())
		return err
	}
	s.emit("info", "打开安装向导", "请按提示将证书安装到「受信任的根证书颁发机构」")
	return nil
}

// StartCapture 启动抓包。
func (s *Service) StartCapture() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.capturing {
		return nil
	}

	listener := capture.FuncListener{
		CaptureFn: s.onCapture,
		LogFn:     func(msg string) { s.emit("log", msg, "") },
	}

	s.proxy = capture.NewProxy(s.port, s.authority, listener)
	s.proxy.SetHostFilter(s.hostFilter)
	s.proxy.SetMitmHostFilter(s.mitmHostFilter)
	s.proxy.SetPathFilter(s.pathFilter)
	s.proxy.SetDebugCaptureAll(s.captureAll)

	if err := s.proxy.Start(); err != nil {
		s.emit("error", "启动抓包", err.Error())
		return err
	}

	if s.autoSetProxy && sysproxy.IsWindows() {
		s.winProxy = &sysproxy.Windows{}
		if err := s.winProxy.Enable("127.0.0.1", s.port); err != nil {
			s.emit("error", "设置系统代理", err.Error())
			s.winProxy = nil
		} else {
			s.emit("info", "系统代理", fmt.Sprintf("已设置为 127.0.0.1:%d", s.port))
		}
	}

	s.authDedup.Reset()
	s.capturing = true
	s.emit("info", "抓包已启动", fmt.Sprintf("代理监听 127.0.0.1:%d，请打开目标 App 操作", s.port))

	if !s.IsCaInstalled() {
		s.emit("error", "提示", "CA 尚未安装，HTTPS 可能无法解密。请先点击「安装证书」")
	}
	return nil
}

// StopCapture 停止抓包并确保恢复系统代理。
func (s *Service) StopCapture() {
	s.mu.Lock()
	wasCapturing := s.capturing
	proxy := s.proxy
	s.proxy = nil
	s.capturing = false
	s.mu.Unlock()

	if proxy != nil {
		proxy.Stop()
	}

	s.mu.Lock()
	restored := s.restoreProxyLocked()
	s.mu.Unlock()

	if restored {
		s.emit("info", "系统代理", "已恢复网络设置")
	}
	if wasCapturing {
		s.emit("info", "抓包已停止", "")
	}
}

// CleanupStaleProxy 启动时清理上次异常退出遗留的本机代理。
func (s *Service) CleanupStaleProxy() bool {
	if !sysproxy.IsWindows() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.capturing || s.winProxy != nil {
		return false
	}
	snap, err := sysproxy.ReadCurrent()
	if err != nil || !sysproxy.IsLocalGrabbyProxy(snap) {
		return false
	}
	return sysproxy.ForceDisable() == nil
}

func (s *Service) restoreProxyLocked() bool {
	if s.winProxy != nil {
		s.winProxy.Restore()
		s.winProxy = nil
		return true
	}
	snap, err := sysproxy.ReadCurrent()
	if err != nil || !sysproxy.IsLocalGrabbyProxy(snap) {
		return false
	}
	return sysproxy.ForceDisable() == nil
}

func (s *Service) onCapture(ev capture.Event) {
	// 静态资源仅不提取/不展示，不影响代理转发
	if capture.IsStaticResource(ev.Path) {
		return
	}
	fields := capture.ExtractAuthInfo(ev)
	s.emitCapture(ev, fields)
}

// SystemProxyStatus 返回系统代理状态摘要。
func (s *Service) SystemProxyStatus() (enabled bool, server string, stale bool) {
	if !sysproxy.IsWindows() {
		return false, "", false
	}
	snap, err := sysproxy.ReadCurrent()
	if err != nil {
		return false, "", false
	}
	stale = sysproxy.IsLocalGrabbyProxy(snap) && !s.IsCapturing()
	return snap.Enabled, snap.Server, stale
}

// RestoreSystemProxy 恢复或关闭系统代理。
func (s *Service) RestoreSystemProxy() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.restoreProxyLocked() {
		s.emit("info", "系统代理", "已恢复网络设置")
		return nil
	}
	s.emit("info", "系统代理", "当前未检测到 Grabby 代理设置")
	return nil
}
