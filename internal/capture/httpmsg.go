package capture

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// HTTPMessage 表示完整 HTTP 报文。
type HTTPMessage struct {
	RequestLine string
	Headers     map[string]string
	Body        []byte
	HeaderText  string
	BodyText    string
}

func (m *HTTPMessage) Method() string {
	if m.RequestLine == "" {
		return ""
	}
	if i := strings.IndexByte(m.RequestLine, ' '); i > 0 {
		return m.RequestLine[:i]
	}
	return m.RequestLine
}

func (m *HTTPMessage) Path() string {
	if m.RequestLine == "" {
		return ""
	}
	parts := strings.Split(m.RequestLine, " ")
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

func (m *HTTPMessage) StatusLine() string {
	return m.RequestLine
}

// IsHTTP11Request 判断是否为 HTTP/1.1 请求行。
func IsHTTP11Request(msg *HTTPMessage) bool {
	if msg == nil || msg.RequestLine == "" {
		return false
	}
	line := strings.TrimSpace(msg.RequestLine)
	return strings.HasPrefix(line, "GET ") ||
		strings.HasPrefix(line, "POST ") ||
		strings.HasPrefix(line, "PUT ") ||
		strings.HasPrefix(line, "HEAD ") ||
		strings.HasPrefix(line, "DELETE ") ||
		strings.HasPrefix(line, "OPTIONS ")
}

// IsHTTP11Response 判断是否为 HTTP/1.1 响应行。
func IsHTTP11Response(msg *HTTPMessage) bool {
	if msg == nil || msg.RequestLine == "" {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(msg.RequestLine), "HTTP/")
}

// LooksLikeJSON 简单判断响应体是否像 JSON。
func LooksLikeJSON(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "{") && strings.Contains(t, "code")
}

// ReadMessage 从流中读取完整 HTTP 报文。
func ReadMessage(r io.Reader) (*HTTPMessage, error) {
	return ReadMessageAfterRequestLine(r, "")
}

// ReadMessageAfterRequestLine 在已有请求行时继续读取。
func ReadMessageAfterRequestLine(r io.Reader, requestLine string) (*HTTPMessage, error) {
	var raw bytes.Buffer
	var headerStr string

	if requestLine != "" {
		headerStr = readHeaderBlock(r, requestLine, &raw)
	} else {
		if err := readUntilHeaderEnd(r, &raw); err != nil && err != io.EOF {
			return nil, err
		}
		headerStr = raw.String()
	}

	msg := parseHeaders(headerStr)

	contentLength := -1
	if cl := header("Content-Length", msg.Headers); cl != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(cl)); err == nil {
			contentLength = n
		}
	}
	te := header("Transfer-Encoding", msg.Headers)

	var bodyOut bytes.Buffer
	if strings.Contains(strings.ToLower(te), "chunked") {
		if err := readChunked(r, &bodyOut); err != nil && err != io.EOF {
			return nil, err
		}
	} else if contentLength >= 0 {
		if _, err := io.CopyN(&bodyOut, r, int64(contentLength)); err != nil && err != io.EOF {
			return nil, err
		}
	}

	msg.Body = bodyOut.Bytes()
	msg.BodyText = DecodeBody(msg.Headers, msg.Body)
	return msg, nil
}

func readUntilHeaderEnd(r io.Reader, raw *bytes.Buffer) error {
	var b0, b1, b2, b3 byte
	for {
		var b [1]byte
		n, _ := r.Read(b[:])
		if n == 0 {
			break
		}
		raw.WriteByte(b[0])
		b0, b1, b2, b3 = b1, b2, b3, b[0]
		if b0 == 13 && b1 == 10 && b2 == 13 && b3 == 10 {
			break
		}
	}
	return nil
}

func readHeaderBlock(r io.Reader, requestLine string, raw *bytes.Buffer) string {
	raw.WriteString(requestLine)
	raw.WriteString("\r\n")
	var b0, b1, b2, b3 byte = 13, 10, 0, 0
	for {
		var b [1]byte
		n, _ := r.Read(b[:])
		if n == 0 {
			break
		}
		raw.WriteByte(b[0])
		b0, b1, b2, b3 = b1, b2, b3, b[0]
		if b0 == 13 && b1 == 10 && b2 == 13 && b3 == 10 {
			break
		}
	}
	return raw.String()
}

func readChunked(r io.Reader, out *bytes.Buffer) error {
	for {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		size, err := strconv.ParseInt(line, 16, 64)
		if err != nil {
			return err
		}
		if size == 0 {
			_, _ = readLine(r)
			break
		}
		if _, err := io.CopyN(out, r, size); err != nil {
			return err
		}
		_, _ = readLine(r)
	}
	return nil
}

func readLine(r io.Reader) (string, error) {
	var line bytes.Buffer
	for {
		var b [1]byte
		n, err := r.Read(b[:])
		if n == 0 {
			if line.Len() == 0 {
				return "", err
			}
			return line.String(), err
		}
		if b[0] == '\n' {
			break
		}
		if b[0] != '\r' {
			line.WriteByte(b[0])
		}
	}
	return line.String(), nil
}

func parseHeaders(headerStr string) *HTTPMessage {
	msg := &HTTPMessage{Headers: make(map[string]string), HeaderText: headerStr}
	lines := strings.Split(headerStr, "\r\n")
	if len(lines) > 0 {
		msg.RequestLine = lines[0]
	}
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			msg.Headers[strings.ToLower(k)] = v
		}
	}
	return msg
}

func header(name string, headers map[string]string) string {
	return headers[strings.ToLower(name)]
}

// DecodeBody 解压 gzip/deflate 并转为文本。
func DecodeBody(headers map[string]string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	data := body
	enc := header("Content-Encoding", headers)
	lower := strings.ToLower(enc)

	if strings.Contains(lower, "gzip") && len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return fmt.Sprintf("[gzip解压失败] %v", err)
		}
		defer gr.Close()
		out, err := io.ReadAll(gr)
		if err != nil {
			return fmt.Sprintf("[gzip解压失败] %v", err)
		}
		data = out
	} else if strings.Contains(lower, "deflate") {
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		out, err := io.ReadAll(fr)
		if err != nil {
			return fmt.Sprintf("[deflate解压失败] %v", err)
		}
		data = out
	}

	return string(data)
}

// BuildMessage 重建 HTTP 报文字节。
func BuildMessage(statusOrRequestLine string, headers map[string]string, body []byte) ([]byte, error) {
	bodyLen := 0
	if body != nil {
		bodyLen = len(body)
	}

	clean := make(map[string]string, len(headers))
	hasCL := false
	for k, v := range headers {
		if strings.EqualFold(k, "transfer-encoding") {
			continue
		}
		if strings.EqualFold(k, "content-length") {
			clean[k] = strconv.Itoa(bodyLen)
			hasCL = true
			continue
		}
		clean[k] = v
	}
	if !hasCL {
		clean["Content-Length"] = strconv.Itoa(bodyLen)
	}

	var sb strings.Builder
	sb.WriteString(statusOrRequestLine)
	sb.WriteString("\r\n")
	for k, v := range clean {
		sb.WriteString(k)
		sb.WriteString(": ")
		sb.WriteString(v)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	var out bytes.Buffer
	out.WriteString(sb.String())
	if bodyLen > 0 {
		out.Write(body)
	}
	return out.Bytes(), nil
}
