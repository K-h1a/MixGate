package tlsmgr

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

type peekedConn struct {
	net.Conn
	reader io.Reader
}

func (p *peekedConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

type HTTPSRedirectListener struct {
	inner     net.Listener
	tlsCfg    *tls.Config
	connCh    chan net.Conn
	doneCh    chan struct{}
	closeOnce sync.Once
}

func NewHTTPSRedirectListener(inner net.Listener, tlsCfg *tls.Config) *HTTPSRedirectListener {
	l := &HTTPSRedirectListener{
		inner:  inner,
		tlsCfg: tlsCfg,
		connCh: make(chan net.Conn, 64),
		doneCh: make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *HTTPSRedirectListener) acceptLoop() {
	for {
		raw, err := l.inner.Accept()
		if err != nil {
			select {
			case <-l.doneCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				l.closeInternal()
				return
			}
		}
		go l.handleRawConn(raw)
	}
}

func (l *HTTPSRedirectListener) handleRawConn(raw net.Conn) {
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	first := make([]byte, 1)
	n, err := raw.Read(first)
	if err != nil || n == 0 {
		_ = raw.Close()
		return
	}

	if first[0] == 0x16 {
		_ = raw.SetReadDeadline(time.Time{})
		wrapped := &peekedConn{
			Conn:   raw,
			reader: io.MultiReader(bytes.NewReader(first[:n]), raw),
		}
		tlsConn := tls.Server(wrapped, l.tlsCfg)
		select {
		case l.connCh <- tlsConn:
		case <-l.doneCh:
			_ = tlsConn.Close()
		}
		return
	}

	br := bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(first[:n]), raw), 8192))
	reqLine, rErr := br.ReadString('\n')
	if rErr != nil && len(reqLine) == 0 {
		_ = raw.Close()
		return
	}

	if !looksLikePlainHTTP(reqLine) {
		_ = raw.Close()
		return
	}

	reqPath := "/"
	parts := strings.Fields(reqLine)
	if len(parts) >= 2 && strings.HasPrefix(parts[1], "/") {
		reqPath = sanitizeHeaderValue(parts[1])
	}

	host := ""
	for i := 0; i < 64; i++ {
		line, hErr := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if len(trimmed) > 5 && strings.EqualFold(trimmed[:5], "host:") {
			host = sanitizeHeaderValue(strings.TrimSpace(trimmed[5:]))
		}
		if hErr != nil {
			break
		}
	}

	if host == "" {
		if tcpAddr, ok := raw.LocalAddr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
			host = fmt.Sprintf("127.0.0.1:%d", tcpAddr.Port)
		} else {
			host = "localhost"
		}
	}

	location := "https://" + host + reqPath
	resp := fmt.Sprintf("HTTP/1.1 308 Permanent Redirect\r\nLocation: %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", location)
	_ = raw.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, _ = raw.Write([]byte(resp))
	_ = raw.Close()
}

func looksLikePlainHTTP(line string) bool {
	prefixes := []string{"GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "}
	for _, p := range prefixes {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

func sanitizeHeaderValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(v))
}

func (l *HTTPSRedirectListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.connCh:
		return conn, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *HTTPSRedirectListener) closeInternal() {
	l.closeOnce.Do(func() {
		close(l.doneCh)
		_ = l.inner.Close()
	})
}

func (l *HTTPSRedirectListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.doneCh)
		err = l.inner.Close()
	})
	return err
}

func (l *HTTPSRedirectListener) Addr() net.Addr {
	return l.inner.Addr()
}
