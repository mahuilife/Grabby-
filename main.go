package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/grabby/grabby/internal/app"
	"github.com/grabby/grabby/internal/capture"
	"github.com/grabby/grabby/internal/cert"
	"github.com/grabby/grabby/internal/sysproxy"
	"github.com/grabby/grabby/internal/ui"
)

const uiPort = 19527

func main() {
	cli := flag.Bool("cli", false, "使用命令行模式（默认启动 GUI）")
	port := flag.Int("port", 8888, "本地代理监听端口")
	certDir := flag.String("cert-dir", defaultCertDir(), "证书存储目录")
	hostFilter := flag.String("host", "", "仅抓包匹配的域名（子串）")
	mitmHost := flag.String("mitm-host", "", "仅对这些域名做 TLS 解密")
	pathFilter := flag.String("path", "", "仅抓包匹配的路径（子串）")
	captureAll := flag.Bool("all", true, "解密全部 HTTPS 并抓包")
	setProxy := flag.Bool("set-proxy", false, "自动设置 Windows 系统代理")
	installCA := flag.Bool("install-ca", false, "安装 CA 根证书到用户受信任根")
	openCA := flag.Bool("open-ca", false, "打开 CA 证书安装向导")
	restoreProxy := flag.Bool("restore-proxy", false, "恢复/关闭系统代理（网络异常时使用）")
	flag.Parse()

	if *restoreProxy {
		if !sysproxy.IsWindows() {
			fmt.Fprintln(os.Stderr, "非 Windows 系统，请手动关闭系统代理")
			os.Exit(1)
		}
		snap, err := sysproxy.ReadCurrent()
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取代理设置失败: %v\n", err)
			os.Exit(1)
		}
		if sysproxy.IsLocalGrabbyProxy(snap) {
			if err := sysproxy.ForceDisable(); err != nil {
				fmt.Fprintf(os.Stderr, "关闭代理失败: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("已关闭本机代理，网络应已恢复")
		} else if snap.Enabled {
			fmt.Printf("当前代理为 %s，非 Grabby 设置，未做修改\n", snap.Server)
		} else {
			fmt.Println("系统代理未启用")
		}
		return
	}

	if *cli || *installCA || *openCA {
		runCLI(*port, *certDir, *hostFilter, *mitmHost, *pathFilter, *captureAll, *setProxy, *installCA, *openCA)
		return
	}

	runGUI(*certDir, *port)
}

func runGUI(certDir string, port int) {
	srv, err := ui.NewServer(certDir, port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "初始化失败: %v\n", err)
		os.Exit(1)
	}

	if err := srv.Start(uiPort); err != nil {
		fmt.Fprintf(os.Stderr, "启动控制台失败: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Grabby 控制台已打开: %s\n", srv.UIURL())
	fmt.Println("关闭窗口或按 Ctrl+C 退出…")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	fmt.Println("\n正在停止…")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	fmt.Println("已停止")
}

func runCLI(port int, certDir, hostFilter, mitmHost, pathFilter string, captureAll, setProxy, installCA, openCA bool) {
	capture.SetPrefix("Grabby")
	cert.SetCaSubject(app.CAName)

	authority, err := cert.NewAuthority(certDir, app.CAName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "初始化证书失败: %v\n", err)
		os.Exit(1)
	}

	if openCA {
		if err := cert.OpenInstallWizard(authority.CaCertFile()); err != nil {
			fmt.Fprintf(os.Stderr, "打开安装向导失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("已打开 CA 证书安装向导，请按提示安装到「受信任的根证书颁发机构」")
		return
	}

	if installCA {
		r := cert.InstallToUserRoot(authority.CaCertFile())
		fmt.Println(r.Message)
		if r.Detail != "" {
			fmt.Println(r.Detail)
		}
		if !r.Success && !r.AlreadyInstalled {
			fmt.Printf("也可手动安装: %s\n", authority.CaCertFile())
		}
		if !setProxy {
			return
		}
	}

	authDedup := capture.NewAuthDedup()
	listener := capture.FuncListener{
		CaptureFn: func(ev capture.Event) { onCaptureCLI(ev, authDedup) },
		LogFn:     func(msg string) { capture.Log(msg) },
	}

	proxy := capture.NewProxy(port, authority, listener)
	proxy.SetHostFilter(hostFilter)
	proxy.SetMitmHostFilter(mitmHost)
	proxy.SetPathFilter(pathFilter)
	proxy.SetDebugCaptureAll(captureAll)

	if err := proxy.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "启动代理失败: %v\n", err)
		os.Exit(1)
	}

	var winProxy *sysproxy.Windows
	if setProxy {
		if !sysproxy.IsWindows() {
			fmt.Fprintln(os.Stderr, "非 Windows 系统，请手动设置代理为 127.0.0.1:"+fmt.Sprint(port))
		} else {
			winProxy = &sysproxy.Windows{}
			if err := winProxy.Enable("127.0.0.1", port); err != nil {
				fmt.Fprintf(os.Stderr, "设置系统代理失败: %v\n", err)
			} else {
				fmt.Printf("已设置系统代理: 127.0.0.1:%d\n", port)
			}
		}
	}

	fmt.Printf("Grabby 抓包助手已启动 (CLI 模式)\n")
	fmt.Printf("  代理地址: 127.0.0.1:%d\n", port)
	fmt.Printf("  CA 证书:  %s\n", authority.CaCertFile())
	if !cert.IsCaInstalled(authority.CaCertFile()) {
		fmt.Println("  ⚠ CA 尚未安装，HTTPS 解密可能失败。运行: grabby -install-ca")
	}
	fmt.Println("  按 Ctrl+C 停止…")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	fmt.Println("\n正在停止…")
	proxy.Stop()
	if winProxy != nil {
		winProxy.Restore()
		fmt.Println("已恢复系统代理设置")
	}
}

func onCaptureCLI(ev capture.Event, dedup *capture.AuthDedup) {
	fields := capture.ExtractAuthInfo(ev)
	if len(fields) == 0 || !dedup.Accept(capture.MainDomain(ev.Host), fields) {
		return
	}
	fmt.Println(strings.Repeat("─", 60))
	source, _ := capture.ResolveSource(ev)
	if source != "" {
		fmt.Printf("[%s] [%s] %s %s%s\n", ev.Time.Format("15:04:05"), source, ev.Method, ev.Host, ev.Path)
	} else {
		fmt.Printf("[%s] %s %s%s\n", ev.Time.Format("15:04:05"), ev.Method, ev.Host, ev.Path)
	}

	for _, f := range fields {
		display := f.Value
		if len(display) > 200 {
			display = display[:200] + "..."
		}
		fmt.Printf("  %s: %s\n", f.Label, display)
	}
}

func defaultCertDir() string {
	home, err := os.UserConfigDir()
	if err != nil {
		return ".grabby/certs"
	}
	return filepath.Join(home, "Grabby", "certs")
}
