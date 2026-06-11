package capture

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/grabby/grabby/internal/cert"
)

// HTTP/2 空 SETTINGS 帧（服务端必须先发，否则客户端 h2 会死等）
var h2ServerSettings = []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}

// Proxy 本地 HTTPS MITM 代理。
type Proxy struct {
	port            int
	ca              *cert.Authority
	listener        Listener
	hostFilter      atomic.Value // string
	mitmHostFilter  atomic.Value // string
	pathFilter      atomic.Value // string
	debugCaptureAll atomic.Bool
	running         atomic.Bool
	server          net.Listener
	wg              sync.WaitGroup
	connMu          sync.Mutex
	conns           map[net.Conn]struct{}
}

// NewProxy 创建 MITM 代理实例。
func NewProxy(port int, ca *cert.Authority, listener Listener) *Proxy {
	p := &Proxy{port: port, ca: ca, listener: listener}
	p.hostFilter.Store("")
	p.mitmHostFilter.Store("")
	p.pathFilter.Store("")
	p.debugCaptureAll.Store(true)
	return p
}

func (p *Proxy) SetHostFilter(v string) {
	p.hostFilter.Store(strings.TrimSpace(v))
}

func (p *Proxy) SetMitmHostFilter(v string) {
	p.mitmHostFilter.Store(strings.TrimSpace(v))
}

func (p *Proxy) SetPathFilter(v string) {
	p.pathFilter.Store(strings.TrimSpace(v))
}

func (p *Proxy) SetDebugCaptureAll(v bool) {
	p.debugCaptureAll.Store(v)
}

func (p *Proxy) Port() int { return p.port }

func (p *Proxy) IsRunning() bool { return p.running.Load() }

// Start 启动代理监听。
func (p *Proxy) Start() error {
	if p.running.Load() {
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.port))
	if err != nil {
		return err
	}
	p.server = ln
	p.running.Store(true)
	p.wg.Add(1)
	go p.serve()
	return nil
}

// Stop 停止代理。
func (p *Proxy) Stop() {
	if !p.running.Load() {
		return
	}
	p.running.Store(false)
	if p.server != nil {
		_ = p.server.Close()
	}
	p.closeAllConns()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		p.notifyLog("部分连接仍在关闭，抓包已停止")
	}
}

func (p *Proxy) trackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.connMu.Lock()
	if p.conns == nil {
		p.conns = make(map[net.Conn]struct{})
	}
	p.conns[c] = struct{}{}
	p.connMu.Unlock()
}

func (p *Proxy) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.connMu.Lock()
	delete(p.conns, c)
	p.connMu.Unlock()
}

func (p *Proxy) closeAllConns() {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	now := time.Now()
	for c := range p.conns {
		_ = c.SetDeadline(now)
		_ = c.Close()
	}
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	p.notifyLog(fmt.Sprintf("代理监听中 127.0.0.1:%d，等待客户端连接…", p.port))
	mode := " [仅指定域名]"
	if p.debugCaptureAll.Load() {
		mode = " [全开抓包模式]"
	}
	Log(fmt.Sprintf("代理已启动 127.0.0.1:%d%s", p.port, mode))

	for p.running.Load() {
		conn, err := p.server.Accept()
		if err != nil {
			if p.running.Load() {
				p.notifyLog("accept失败: " + err.Error())
			}
			break
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.trackConn(c)
			defer p.untrackConn(c)
			h := &clientHandler{proxy: p, client: c}
			h.run()
		}(conn)
	}
	p.notifyLog("代理已停止监听")
}

func (p *Proxy) notifyLog(msg string) {
	if p.listener != nil {
		p.listener.OnLog(msg)
	}
}

type clientHandler struct {
	proxy  *Proxy
	client net.Conn
}

func (h *clientHandler) run() {
	hostHint := ""
	defer h.client.Close()
	defer func() {
		if r := recover(); r != nil {
			if h.proxy.needMitm(hostHint) {
				h.proxy.notifyLog(fmt.Sprintf("连接结束 %s: %v", hostHint, r))
			}
		}
	}()
	hostHint = h.handle()
}

func (h *clientHandler) handle() string {
	_ = h.client.SetDeadline(time.Now().Add(120 * time.Second))
	br := bufio.NewReader(h.client)

	firstLine, err := readRequestLine(br)
	if err != nil || firstLine == "" {
		return ""
	}

	if strings.HasPrefix(firstLine, "CONNECT ") {
		return h.handleConnect(firstLine, br)
	}
	if isProxyHTTPRequest(firstLine) {
		LogEvent("代理请求首行: " + firstLine)
		return h.handleForwardProxy(firstLine, br)
	}
	LogEvent("未知首行: " + abbrev(firstLine, 120))
	h.proxy.notifyLog("未知请求: " + abbrev(firstLine, 120))
	_, _ = h.client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	return ""
}

func (h *clientHandler) handleConnect(connectLine string, br *bufio.Reader) string {
	target := strings.TrimSpace(strings.TrimPrefix(connectLine, "CONNECT "))
	host := target
	port := 443
	if idx := strings.IndexByte(target, ':'); idx > 0 {
		host = target[:idx]
		fmt.Sscanf(target[idx+1:], "%d", &port)
	} else {
		host = strings.Fields(target)[0]
	}

	skipHeaders(br)

	LogEvent(fmt.Sprintf("CONNECT %s:%d%s", host, port, mitmTag(h.proxy.needMitm(host))))
	if h.proxy.needMitm(host) {
		h.proxy.notifyLog(fmt.Sprintf("CONNECT %s:%d", host, port))
	}

	_, _ = h.client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if !h.proxy.needMitm(host) {
		h.tunnelPlain(host, port)
		return host
	}

	h.proxy.notifyLog(fmt.Sprintf("MITM 解密 %s:%d", host, port))

	tlsCfg, err := h.proxy.ca.ServerTLSConfig(host)
	if err != nil {
		h.proxy.notifyLog(fmt.Sprintf("MITM 证书失败 %s，改直连: %s", host, abbrev(err.Error(), 120)))
		LogEvent(fmt.Sprintf("证书失败->直连 %s (%s)", host, abbrev(err.Error(), 80)))
		h.tunnelPlain(host, port)
		return host
	}

	_ = h.client.SetDeadline(time.Time{})
	serverTLS := tls.Server(h.client, tlsCfg)
	if err := serverTLS.Handshake(); err != nil {
		h.proxy.notifyLog(fmt.Sprintf("TLS 握手失败 %s，改直连: %s", host, abbrev(err.Error(), 120)))
		h.tunnelPlain(host, port)
		return host
	}

	h.proxy.notifyLog("TLS 握手成功 " + host)
	alpn := serverTLS.ConnectionState().NegotiatedProtocol
	if alpn != "" {
		h.proxy.notifyLog("ALPN 协商: " + alpn)
		LogEvent(fmt.Sprintf("TLS OK %s ALPN=%s", host, alpn))
	} else {
		LogEvent(fmt.Sprintf("TLS OK %s ALPN=(未获取)", host))
	}

	if strings.EqualFold(alpn, "h2") {
		h.proxy.notifyLog("HTTP/2 连接，发送 SETTINGS 并透明转发")
		LogEvent(fmt.Sprintf("HTTP/2 透明转发 %s（二进制流，仅统计字节数）", host))
		_, _ = serverTLS.Write(h2ServerSettings)
		h.relayH2(serverTLS, host, port, nil)
		_ = serverTLS.Close()
		return host
	}

	h.proxy.notifyLog("等待 " + host + " 的 HTTP/1.1 请求…")
	LogEvent("等待 HTTP/1.1 " + host)

	var upstream *tls.Conn
	gotHTTP := false

	for {
		req, err := ReadMessage(serverTLS)
		if err != nil {
			if !gotHTTP {
				h.proxy.notifyLog(fmt.Sprintf("未读到 HTTP 请求 %s: %s", host, abbrev(err.Error(), 120)))
				LogEvent(fmt.Sprintf("TLS读失败 %s: %s", host, abbrev(err.Error(), 80)))
			}
			break
		}
		if req.RequestLine == "" {
			if !gotHTTP {
				h.proxy.notifyLog("客户端未发送 HTTP 数据 " + host + "（证书未信任？请安装 CA 并重启目标应用）")
			}
			break
		}

		if isHTTP2Preface(req.RequestLine) || !IsHTTP11Request(req) {
			h.proxy.notifyLog("非 HTTP/1.1 请求: " + abbrev(req.RequestLine, 80))
			LogEvent(fmt.Sprintf("非 HTTP/1.1 首行 -> H2 转发 %s", host))
			_, _ = serverTLS.Write(h2ServerSettings)
			h.relayH2(serverTLS, host, port, nil)
			break
		}

		gotHTTP = true
		if upstream == nil {
			upstream, err = h.connectUpstream(host, port)
			if err != nil {
				break
			}
			h.proxy.trackConn(upstream)
		}

		reqBytes, _ := rebuildRequest(req)
		if _, err := upstream.Write(reqBytes); err != nil {
			break
		}

		resp, err := ReadMessage(upstream)
		if err != nil || !IsHTTP11Response(resp) {
			if err == nil {
				h.proxy.notifyLog("上游响应非 HTTP/1.1，跳过")
			}
			break
		}

		respBytes, _ := rebuildResponse(resp)
		if _, err := serverTLS.Write(respBytes); err != nil {
			break
		}

		path := req.Path()
		Packet("抓包", host, req.Method(), path, req.BodyText, resp.StatusLine(), resp.BodyText)
		if h.proxy.shouldCapture(host, path) {
			if !h.proxy.debugCaptureAll.Load() {
				h.proxy.notifyLog(fmt.Sprintf("命中 %s %s", req.Method(), path))
			}
			h.fireCapture(host, port, req, resp)
		}

		if connClose(req.Headers) || connClose(resp.Headers) {
			break
		}
	}

	if upstream != nil {
		h.proxy.untrackConn(upstream)
		_ = upstream.Close()
	}
	_ = serverTLS.Close()
	return host
}

func (h *clientHandler) handleForwardProxy(requestLine string, br *bufio.Reader) string {
	parts := strings.SplitN(requestLine, " ", 3)
	if len(parts) < 3 {
		h.proxy.notifyLog("代理请求格式错误: " + abbrev(requestLine, 120))
		_, _ = h.client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return ""
	}
	method, url := parts[0], parts[1]
	host, port, path, https, ok := parseProxyURL(url)
	if !ok {
		h.proxy.notifyLog("不支持的代理 URL: " + abbrev(url, 120))
		_, _ = h.client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return ""
	}

	if !h.proxy.needMitm(host) {
		h.proxy.notifyLog(fmt.Sprintf("代理转发(非MITM) %s %s%s", method, host, path))
		h.forwardPlainProxy(br, requestLine, host, port, path, https)
		return host
	}

	h.proxy.notifyLog(fmt.Sprintf("代理 MITM %s %s%s", method, host, path))
	req, err := ReadMessageAfterRequestLine(br, requestLine)
	if err != nil {
		return host
	}
	req.RequestLine = method + " " + path + " HTTP/1.1"

	var upIn io.Reader
	var upOut io.Writer
	var closer io.Closer

	if https {
		upConn, err := h.connectUpstream(host, port)
		if err != nil {
			return host
		}
		upIn, upOut, closer = upConn, upConn, upConn
	} else {
		up, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 30*time.Second)
		if err != nil {
			return host
		}
		upIn, upOut, closer = up, up, up
	}
	defer closer.Close()

	reqBytes, _ := rebuildRequest(req)
	if _, err := upOut.Write(reqBytes); err != nil {
		return host
	}
	resp, err := ReadMessage(upIn)
	if err != nil {
		return host
	}
	respBytes, _ := rebuildResponse(resp)
	_, _ = h.client.Write(respBytes)

	Packet("抓包", host, method, path, req.BodyText, resp.StatusLine(), resp.BodyText)
	if h.proxy.shouldCapture(host, path) {
		h.fireCapture(host, port, req, resp)
	}
	return host
}

func (h *clientHandler) forwardPlainProxy(br *bufio.Reader, requestLine, host string, port int, path string, https bool) {
	req, err := ReadMessageAfterRequestLine(br, requestLine)
	if err != nil {
		return
	}
	req.RequestLine = req.Method() + " " + path + " HTTP/1.1"

	var upIn io.Reader
	var upOut io.Writer
	var closer io.Closer

	if https {
		upConn, err := h.connectUpstream(host, port)
		if err != nil {
			return
		}
		upIn, upOut, closer = upConn, upConn, upConn
	} else {
		up, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 30*time.Second)
		if err != nil {
			return
		}
		upIn, upOut, closer = up, up, up
	}
	defer closer.Close()

	reqBytes, _ := rebuildRequest(req)
	_, _ = upOut.Write(reqBytes)
	resp, err := ReadMessage(upIn)
	if err != nil {
		return
	}
	respBytes, _ := rebuildResponse(resp)
	_, _ = h.client.Write(respBytes)
}

func (h *clientHandler) tunnelPlain(host string, port int) {
	upstream, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 30*time.Second)
	if err != nil {
		return
	}
	h.proxy.trackConn(upstream)
	defer func() {
		h.proxy.untrackConn(upstream)
		upstream.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pump(h.client, upstream, h.proxy.debugCaptureAll.Load(), "直连↑ "+host)
	}()
	go func() {
		defer wg.Done()
		pump(upstream, h.client, h.proxy.debugCaptureAll.Load(), "直连↓ "+host)
	}()
	wg.Wait()
}

func (h *clientHandler) relayH2(clientSide net.Conn, host string, port int, peek []byte) {
	upstream, err := h.connectUpstreamH2(host, port)
	if err != nil {
		return
	}
	h.proxy.trackConn(upstream)
	defer func() {
		h.proxy.untrackConn(upstream)
		upstream.Close()
	}()

	if len(peek) > 0 {
		_, _ = upstream.Write(peek)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pump(clientSide, upstream, true, "H2↑ "+host)
	}()
	go func() {
		defer wg.Done()
		pump(upstream, clientSide, true, "H2↓ "+host)
	}()
	wg.Wait()
}

func (h *clientHandler) connectUpstream(host string, port int) (*tls.Conn, error) {
	cfg := cert.ClientTLSConfig([]string{"http/1.1"})
	return tls.Dial("tcp", fmt.Sprintf("%s:%d", host, port), cfg)
}

func (h *clientHandler) connectUpstreamH2(host string, port int) (*tls.Conn, error) {
	cfg := cert.ClientTLSConfig([]string{"h2", "http/1.1"})
	conn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", host, port), cfg)
	if err != nil {
		return nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		_, _ = conn.Write(h2ServerSettings)
	}
	return conn, nil
}

func (h *clientHandler) fireCapture(host string, port int, req, resp *HTTPMessage) {
	Log("fireCapture -> 回调 " + req.Method() + " " + req.Path())
	if h.proxy.listener == nil {
		return
	}
	h.proxy.listener.OnCapture(Event{
		Time:            time.Now(),
		Host:            host,
		Port:            port,
		Method:          req.Method(),
		Path:            req.Path(),
		RequestHeaders:  req.HeaderText,
		RequestBody:     req.BodyText,
		ResponseStatus:  resp.StatusLine(),
		ResponseHeaders: resp.HeaderText,
		ResponseBody:    resp.BodyText,
	})
}

func (p *Proxy) needMitm(host string) bool {
	if host == "" {
		return false
	}
	if p.debugCaptureAll.Load() {
		return true
	}
	mitm := p.mitmHostFilter.Load().(string)
	if mitm != "" {
		return strings.EqualFold(host, mitm) || strings.Contains(host, mitm)
	}
	hf := p.hostFilter.Load().(string)
	return hf == "" || strings.Contains(host, hf)
}

func (p *Proxy) shouldCapture(host, path string) bool {
	if p.debugCaptureAll.Load() {
		return true
	}
	pf := p.pathFilter.Load().(string)
	if pf != "" && (path == "" || !strings.Contains(path, pf)) {
		return false
	}
	hf := p.hostFilter.Load().(string)
	if hf != "" && (host == "" || !strings.Contains(host, hf)) {
		return false
	}
	return true
}

func readRequestLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func skipHeaders(br *bufio.Reader) {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" || line == "\n" {
			return
		}
	}
}

func isProxyHTTPRequest(firstLine string) bool {
	line := strings.TrimSpace(firstLine)
	methods := []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS "}
	found := false
	for _, m := range methods {
		if strings.HasPrefix(line, m) {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 3 {
		return false
	}
	url := parts[1]
	return strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")
}

func parseProxyURL(url string) (host string, port int, path string, https bool, ok bool) {
	if strings.HasPrefix(url, "https://") {
		https = true
		url = strings.TrimPrefix(url, "https://")
		port = 443
	} else if strings.HasPrefix(url, "http://") {
		url = strings.TrimPrefix(url, "http://")
		port = 80
	} else {
		return
	}
	ok = true
	if idx := strings.IndexByte(url, '/'); idx >= 0 {
		path = url[idx:]
		url = url[:idx]
	} else {
		path = "/"
	}
	if url == "" {
		return
	}
	if idx := strings.IndexByte(url, ':'); idx > 0 {
		host = url[:idx]
		fmt.Sscanf(url[idx+1:], "%d", &port)
	} else {
		host = url
	}
	return
}

func sanitizeForwardHeaders(headers map[string]string) {
	for k := range headers {
		if strings.EqualFold(k, "accept-encoding") {
			headers[k] = "gzip, deflate"
		}
	}
}

func toOriginalCaseHeaders(msg *HTTPMessage) map[string]string {
	m := make(map[string]string)
	lines := strings.Split(msg.HeaderText, "\r\n")
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			m[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}
	return m
}

func rebuildRequest(req *HTTPMessage) ([]byte, error) {
	headers := toOriginalCaseHeaders(req)
	sanitizeForwardHeaders(headers)
	return BuildMessage(req.RequestLine, headers, req.Body)
}

func rebuildResponse(resp *HTTPMessage) ([]byte, error) {
	return BuildMessage(resp.RequestLine, toOriginalCaseHeaders(resp), resp.Body)
}

func connClose(headers map[string]string) bool {
	if v, ok := headers["connection"]; ok {
		return strings.Contains(strings.ToLower(v), "close")
	}
	return false
}

func isHTTP2Preface(line string) bool {
	return strings.HasPrefix(line, "PRI ") || strings.Contains(line, "HTTP/2")
}

func mitmTag(need bool) string {
	if need {
		return " ->MITM"
	}
	return " ->直连"
}

func pump(in io.Reader, out io.Writer, log bool, label string) {
	buf := make([]byte, 8192)
	var total int64
	for {
		n, err := in.Read(buf)
		if n > 0 {
			total += int64(n)
			if _, werr := out.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if log && label != "" {
		LogEvent(fmt.Sprintf("%s 共 %d 字节", label, total))
	}
}

// PushbackReader 带预读缓冲的 Reader。
type PushbackReader struct {
	r    io.Reader
	push []byte
}

func NewPushbackReader(r io.Reader, size int) *PushbackReader {
	return &PushbackReader{r: r, push: make([]byte, 0, size)}
}

func (p *PushbackReader) Read(b []byte) (int, error) {
	if len(p.push) > 0 {
		n := copy(b, p.push)
		p.push = p.push[n:]
		return n, nil
	}
	return p.r.Read(b)
}

func (p *PushbackReader) Unread(data []byte) {
	p.push = append(data, p.push...)
}
