package tunnelengine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type wsNetConn struct {
	ws      *websocket.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	reader  io.Reader
}

func newWSNetConn(ws *websocket.Conn) net.Conn {
	return &wsNetConn{ws: ws}
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.reader == nil {
			mt, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if mt != websocket.BinaryMessage && mt != websocket.TextMessage {
				continue
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsNetConn) Close() error {
	return c.ws.Close()
}

func (c *wsNetConn) LocalAddr() net.Addr {
	return c.ws.LocalAddr()
}

func (c *wsNetConn) RemoteAddr() net.Addr {
	return c.ws.RemoteAddr()
}

func (c *wsNetConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}

func (c *wsNetConn) SetReadDeadline(t time.Time) error {
	return c.ws.SetReadDeadline(t)
}

func (c *wsNetConn) SetWriteDeadline(t time.Time) error {
	return c.ws.SetWriteDeadline(t)
}

type wsListener struct {
	ln       net.Listener
	srv      *http.Server
	connCh   chan net.Conn
	closedCh chan struct{}
	once     sync.Once
}

func listenWebSocket(addr, path string, useTLS bool) (net.Listener, error) {
	return listenWebSocketWithTLS(addr, path, useTLS, "", "", "", "", "")
}

func listenWebSocketWithTLS(addr, path string, useTLS bool, certPEM, keyPEM, certPath, keyPath, sni string) (net.Listener, error) {
	baseLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ln := baseLn
	if useTLS {
		tlsCfg, terr := loadOrGenerateTLSConfigWithPEM(certPEM, keyPEM, certPath, keyPath, sni, []string{"http/1.1"})
		if terr != nil {
			_ = baseLn.Close()
			return nil, terr
		}
		ln = tls.NewListener(baseLn, tlsCfg)
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  64 * 1024,
		WriteBufferSize: 64 * 1024,
		CheckOrigin:     func(r *http.Request) bool { return true },
	}

	wl := &wsListener{
		ln:       ln,
		connCh:   make(chan net.Conn, 128),
		closedCh: make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		ws, uErr := upgrader.Upgrade(w, r, nil)
		if uErr != nil {
			return
		}
		nc := newWSNetConn(ws)
		select {
		case wl.connCh <- nc:
		case <-wl.closedCh:
			_ = nc.Close()
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><head><title>Welcome</title></head><body><h1>Service Ready</h1></body></html>"))
	})

	wl.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = wl.srv.Serve(ln)
		wl.once.Do(func() { close(wl.closedCh) })
	}()

	return wl, nil
}

func (w *wsListener) Accept() (net.Conn, error) {
	select {
	case c := <-w.connCh:
		return c, nil
	case <-w.closedCh:
		return nil, net.ErrClosed
	}
}

func (w *wsListener) Close() error {
	w.once.Do(func() { close(w.closedCh) })
	_ = w.srv.Close()
	return w.ln.Close()
}

func (w *wsListener) Addr() net.Addr {
	return w.ln.Addr()
}

func dialWebSocket(ctx context.Context, targetAddr, path string, useTLS bool) (net.Conn, error) {
	return dialWebSocketWithTLSConfig(ctx, targetAddr, path, useTLS, "", nil)
}

func dialWebSocketWithSNI(ctx context.Context, targetAddr, path string, useTLS bool, sni string) (net.Conn, error) {
	return dialWebSocketWithTLSConfig(ctx, targetAddr, path, useTLS, sni, nil)
}

func dialWebSocketWithTLSConfig(ctx context.Context, targetAddr, path string, useTLS bool, sni string, tlsCfg *tls.Config) (net.Conn, error) {
	scheme := "ws"
	if useTLS {
		scheme = "wss"
	}
	u := fmt.Sprintf("%s://%s%s", scheme, targetAddr, path)
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		ReadBufferSize:   64 * 1024,
		WriteBufferSize:  64 * 1024,
	}
	if useTLS {
		if tlsCfg == nil {
			return nil, errors.New("verified TLS config is required for wss tunnel dialer")
		}
		dialer.TLSClientConfig = tlsCfg
	}
	hdr := http.Header{}
	hdr.Set("User-Agent", browserUserAgent)
	if sni != "" {
		hdr.Set("Host", sni)
	}
	ws, _, err := dialer.DialContext(ctx, u, hdr)
	if err != nil {
		return nil, err
	}
	if ws == nil {
		return nil, errors.New("nil websocket conn")
	}
	return newWSNetConn(ws), nil
}
