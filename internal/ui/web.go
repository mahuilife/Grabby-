package ui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"github.com/grabby/grabby/internal/app"
)

//go:embed static/*
var staticFS embed.FS

// Server Web 控制台。
type Server struct {
	svc     *app.Service
	httpSrv *http.Server
	uiURL   string

	logMu   sync.Mutex
	logBuf  []app.LogLine
	logSubs map[chan app.LogLine]struct{}
}

// NewServer 创建 Web GUI 服务。
func NewServer(certDir string, port int) (*Server, error) {
	svc, err := app.New(certDir, port)
	if err != nil {
		return nil, err
	}
	s := &Server{
		svc:     svc,
		logSubs: make(map[chan app.LogLine]struct{}),
	}
	svc.SetOnLog(s.broadcast)
	return s, nil
}

func (s *Server) Service() *app.Service { return s.svc }

func (s *Server) UIURL() string { return s.uiURL }

func (s *Server) broadcast(line app.LogLine) {
	s.logMu.Lock()
	s.logBuf = append(s.logBuf, line)
	if len(s.logBuf) > 500 {
		s.logBuf = s.logBuf[len(s.logBuf)-500:]
	}
	for ch := range s.logSubs {
		select {
		case ch <- line:
		default:
		}
	}
	s.logMu.Unlock()
}

// Start 启动 HTTP 服务并打开浏览器。
func (s *Server) Start(uiPort int) error {
	mux := http.NewServeMux()
	s.registerRoutes(mux)

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return err
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	addr := fmt.Sprintf("127.0.0.1:%d", uiPort)
	s.uiURL = "http://" + addr
	s.httpSrv = &http.Server{Addr: addr, Handler: mux}

	go func() {
		if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.broadcast(app.LogLine{Kind: "error", Title: "控制台异常", Detail: err.Error()})
		}
	}()

	time.Sleep(200 * time.Millisecond)
	if s.svc.CleanupStaleProxy() {
		s.broadcast(app.LogLine{
			Kind:   "info",
			Title:  "系统代理",
			Detail: "已自动清理上次遗留的代理设置",
		})
	}
	openBrowser(s.uiURL + "/launch")
	return nil
}

// Shutdown 关闭 HTTP 服务并停止抓包。
func (s *Server) Shutdown(ctx context.Context) {
	s.svc.StopCapture()
	s.svc.CleanupStaleProxy()
	s.broadcastShutdown()
	time.Sleep(300 * time.Millisecond)
	if s.httpSrv != nil {
		_ = s.httpSrv.Shutdown(ctx)
	}
}

func (s *Server) broadcastShutdown() {
	s.broadcast(app.LogLine{Kind: "shutdown", Title: "Grabby 已关闭"})
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/launch", s.handleLaunch)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/install-ca", s.handleInstallCA)
	mux.HandleFunc("/api/wizard-ca", s.handleWizardCA)
	mux.HandleFunc("/api/open-ca", s.handleOpenCA)
	mux.HandleFunc("/api/start", s.handleStart)
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/restore-proxy", s.handleRestoreProxy)
	mux.HandleFunc("/api/logs", s.handleLogs)
}

func (s *Server) handleLaunch(w http.ResponseWriter, r *http.Request) {
	mainURL := s.uiURL + "/?managed=1"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>启动 Grabby</title></head><body>
<script>
(function () {
  var main = %q;
  var w = window.open(main, "grabby-ui");
  if (w) {
    window.close();
  } else {
    location.replace(main);
  }
})();
</script>
<p style="font-family:sans-serif;text-align:center;color:#666">正在打开 Grabby 控制台…</p>
</body></html>`, mainURL)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	proxyOn, proxyServer, staleProxy := s.svc.SystemProxyStatus()
	writeJSON(w, map[string]any{
		"caInstalled":  s.svc.IsCaInstalled(),
		"capturing":    s.svc.IsCapturing(),
		"port":         s.svc.Port(),
		"caPath":       s.svc.CaCertPath(),
		"proxyEnabled": proxyOn,
		"proxyServer":  proxyServer,
		"staleProxy":   staleProxy,
	})
}

func (s *Server) handleRestoreProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	err := s.svc.RestoreSystemProxy()
	writeJSON(w, map[string]any{"ok": err == nil, "error": errStr(err)})
}

func (s *Server) handleInstallCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result := s.svc.InstallCA()
	writeJSON(w, map[string]any{
		"success":          result.Success,
		"alreadyInstalled": result.AlreadyInstalled,
		"message":          result.Message,
		"detail":           result.Detail,
		"caInstalled":      s.svc.IsCaInstalled(),
	})
}

func (s *Server) handleWizardCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	err := s.svc.OpenCAWizard()
	writeJSON(w, map[string]any{"ok": err == nil, "error": errStr(err)})
}

func (s *Server) handleOpenCA(w http.ResponseWriter, r *http.Request) {
	path := s.svc.CaCertPath()
	err := openFile(path)
	writeJSON(w, map[string]any{"ok": err == nil, "path": path, "error": errStr(err)})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Port       int    `json:"port"`
		HostFilter string `json:"hostFilter"`
		PathFilter string `json:"pathFilter"`
		AutoProxy  bool   `json:"autoProxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Port > 0 {
		s.svc.SetPort(req.Port)
	}
	s.svc.SetHostFilter(req.HostFilter)
	s.svc.SetPathFilter(req.PathFilter)
	s.svc.SetAutoSetProxy(req.AutoProxy)

	err := s.svc.StartCapture()
	writeJSON(w, map[string]any{
		"ok":        err == nil,
		"error":     errStr(err),
		"capturing": s.svc.IsCapturing(),
		"port":      s.svc.Port(),
	})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.svc.StopCapture()
	writeJSON(w, map[string]any{"ok": true, "capturing": false})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan app.LogLine, 32)
	s.logMu.Lock()
	for _, line := range s.logBuf {
		writeSSE(w, line)
	}
	s.logSubs[ch] = struct{}{}
	s.logMu.Unlock()

	defer func() {
		s.logMu.Lock()
		delete(s.logSubs, ch)
		s.logMu.Unlock()
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-ch:
			writeSSE(w, line)
			flusher.Flush()
		case <-time.After(25 * time.Second):
			io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeSSE(w http.ResponseWriter, line app.LogLine) {
	b, _ := json.Marshal(line)
	fmt.Fprintf(w, "data: %s\n\n", b)
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func openFile(path string) error {
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/c", "start", "", path).Start()
	}
	return exec.Command("xdg-open", path).Start()
}
