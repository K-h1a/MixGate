package external

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

type ProxyProtoShim struct {
	listenAddr string
	targetAddr string
	version    byte

	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func StartProxyProtoShim(parent context.Context, listenAddr, targetAddr string, version int) (*ProxyProtoShim, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("proxyproto shim listen %s: %w", listenAddr, err)
	}
	ver := byte(2)
	if version == 1 {
		ver = 1
	}
	ctx, cancel := context.WithCancel(parent)
	s := &ProxyProtoShim{
		listenAddr: ln.Addr().String(),
		targetAddr: targetAddr,
		version:    ver,
		ln:         ln,
		ctx:        ctx,
		cancel:     cancel,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *ProxyProtoShim) Addr() string {
	return s.listenAddr
}

func (s *ProxyProtoShim) Stop() {
	s.cancel()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.wg.Wait()
}

func (s *ProxyProtoShim) acceptLoop() {
	defer s.wg.Done()
	for {
		clientConn, err := s.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			dialer := &net.Dialer{Timeout: 8 * time.Second}
			backend, dErr := dialer.DialContext(s.ctx, "tcp", s.targetAddr)
			if dErr != nil {
				return
			}
			defer backend.Close()
			hdr := proxyproto.HeaderProxyFromAddrs(s.version, c.RemoteAddr(), c.LocalAddr())
			if _, wErr := hdr.WriteTo(backend); wErr != nil {
				return
			}
			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(backend, c)
				if cw, ok := backend.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(c, backend)
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				done <- struct{}{}
			}()
			select {
			case <-done:
			case <-s.ctx.Done():
			}
			_ = c.Close()
			_ = backend.Close()
			<-done
		}(clientConn)
	}
}
