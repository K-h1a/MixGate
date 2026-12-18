package tunnelengine

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type udpNATSession struct {
	clientAddr *net.UDPAddr
	remoteConn *net.UDPConn
	lastActive atomic.Int64
}

type udpDirectRunner struct {
	cfg     agenthub.SyncTunnelItem
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	closers []io.Closer
}

func startUDPDirect(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	ctx, cancel := context.WithCancel(parent)
	r := &udpDirectRunner{
		cfg:    cfg,
		stats:  stats,
		ctx:    ctx,
		cancel: cancel,
	}

	if cfg.Role == "foreign" {
		if cfg.TransportPort > 0 {
			if err := r.startProbeEchoListener(cfg.TransportPort); err != nil {
				cancel()
				return nil, err
			}
		}
		return r, nil
	}

	proto := cfg.Protocol
	if proto == "" {
		proto = "udp"
	}
	if proto == "udp" || proto == "both" {
		if err := r.startUDPForwarder(); err != nil {
			r.Stop()
			return nil, err
		}
	}
	if proto == "tcp" || proto == "both" {
		if err := r.startTCPForwarder(); err != nil {
			r.Stop()
			return nil, err
		}
	}
	return r, nil
}

func (r *udpDirectRunner) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *udpDirectRunner) Stop() {
	r.cancel()
	r.mu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *udpDirectRunner) startProbeEchoListener(port int) error {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("udp_direct probe listener on :%d: %w", port, err)
	}
	configureUDPSocketBuffers(conn)
	r.addCloser(conn)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		bufPtr := getPacketBuf()
		defer putPacketBuf(bufPtr)
		buf := *bufPtr
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if probeID, sentNano, ok := decodeProbePacket(r.cfg.PSK, buf[:n], msgProbeReq); ok {
				resp := encodeProbePacket(r.cfg.PSK, msgProbeResp, probeID, sentNano)
				_, _ = conn.WriteToUDP(resp, from)
			}
		}
	}()
	return nil
}

func (r *udpDirectRunner) startUDPForwarder() error {
	listenAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	targetAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TargetPort)))
	if err != nil {
		return err
	}
	listenConn, err := net.ListenUDP("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("udp_direct listen :%d: %w", r.cfg.ListenPort, err)
	}
	configureUDPSocketBuffers(listenConn)
	r.addCloser(listenConn)

	var sessMu sync.RWMutex
	sessions := make(map[string]*udpNATSession)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				sessMu.Lock()
				for k, s := range sessions {
					_ = s.remoteConn.Close()
					delete(sessions, k)
				}
				sessMu.Unlock()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
				sessMu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						_ = s.remoteConn.Close()
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		bufPtr := getPacketBuf()
		defer putPacketBuf(bufPtr)
		buf := *bufPtr
		for {
			n, clientAddr, err := listenConn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			payload := clampPayloadMTU(buf[:n], r.cfg.MTU)
			r.stats.rxBytes.Add(int64(len(payload)))

			key := clientAddr.String()
			sessMu.RLock()
			sess, ok := sessions[key]
			sessMu.RUnlock()

			if !ok {
				remoteConn, dialErr := net.DialUDP("udp", nil, targetAddr)
				if dialErr != nil {
					r.stats.setError("dial target: " + dialErr.Error())
					continue
				}
				configureUDPSocketBuffers(remoteConn)
				sess = &udpNATSession{
					clientAddr: clientAddr,
					remoteConn: remoteConn,
				}
				sess.lastActive.Store(time.Now().UnixNano())
				sessMu.Lock()
				sessions[key] = sess
				sessMu.Unlock()

				r.wg.Add(1)
				go func(s *udpNATSession, sessKey string) {
					defer r.wg.Done()
					rbPtr := getPacketBuf()
					defer putPacketBuf(rbPtr)
					rb := *rbPtr
					for {
						rn, rerr := s.remoteConn.Read(rb)
						if rerr != nil {
							return
						}
						s.lastActive.Store(time.Now().UnixNano())
						resp := clampPayloadMTU(rb[:rn], r.cfg.MTU)
						r.stats.txBytes.Add(int64(len(resp)))
						_, _ = listenConn.WriteToUDP(resp, s.clientAddr)
					}
				}(sess, key)
			}

			sess.lastActive.Store(time.Now().UnixNano())
			_, _ = sess.remoteConn.Write(payload)
		}
	}()
	return nil
}

func (r *udpDirectRunner) startTCPForwarder() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return fmt.Errorf("udp_direct tcp listen :%d: %w", r.cfg.ListenPort, err)
	}
	r.addCloser(ln)
	target := net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TargetPort))

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer c.Close()
				dialer := &net.Dialer{Timeout: 8 * time.Second}
				remote, err := dialer.DialContext(r.ctx, "tcp", target)
				if err != nil {
					return
				}
				defer remote.Close()
				done := make(chan struct{}, 2)
				go func() {
					n, _ := io.Copy(remote, c)
					r.stats.rxBytes.Add(n)
					done <- struct{}{}
				}()
				go func() {
					n, _ := io.Copy(c, remote)
					r.stats.txBytes.Add(n)
					done <- struct{}{}
				}()
				<-done
			}(clientConn)
		}
	}()
	return nil
}

func (r *udpDirectRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, error) {
	if count <= 0 {
		count = 5
	}
	if r.cfg.TransportPort <= 0 {
		start := time.Now()
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TargetPort)))
		if err != nil {
			return 0, 100, err
		}
		_ = conn.Close()
		return float64(time.Since(start).Microseconds()) / 1000.0, 0, nil
	}

	targetAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TransportPort)))
	if err != nil {
		return 0, 100, err
	}
	conn, err := net.DialUDP("udp", nil, targetAddr)
	if err != nil {
		return 0, 100, err
	}
	defer conn.Close()

	received := 0
	var totalMs float64
	buf := make([]byte, 128)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		pkt := encodeProbePacket(r.cfg.PSK, msgProbeReq, probeID, sentNano)
		if _, err := conn.Write(pkt); err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		if rID, rSent, ok := decodeProbePacket(r.cfg.PSK, buf[:n], msgProbeResp); ok && rID == probeID {
			received++
			totalMs += float64(time.Now().UnixNano()-rSent) / 1e6
		}
	}
	if received == 0 {
		return 0, 100, fmt.Errorf("no probe reply from %s:%d", r.cfg.PeerHost, r.cfg.TransportPort)
	}
	avgMs := totalMs / float64(received)
	loss := float64(count-received) / float64(count) * 100.0
	return avgMs, loss, nil
}
