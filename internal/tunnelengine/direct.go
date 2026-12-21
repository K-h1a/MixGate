package tunnelengine

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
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

type directRunner struct {
	cfg      agenthub.SyncTunnelItem
	preset   PresetParams
	carryTCP bool
	carryUDP bool
	stats    *tunnelRuntimeStats
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	closers  []io.Closer
}

func startDirectTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	ctx, cancel := context.WithCancel(parent)
	carryTCP, carryUDP := EffectiveCarryFlags(cfg)
	r := &directRunner{
		cfg:      cfg,
		preset:   ResolvePreset(cfg),
		carryTCP: carryTCP,
		carryUDP: carryUDP,
		stats:    stats,
		ctx:      ctx,
		cancel:   cancel,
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

	if r.carryTCP {
		if err := r.startTCPForwarder(); err != nil {
			r.Stop()
			return nil, err
		}
	}
	if r.carryUDP {
		if err := r.startUDPForwarder(); err != nil {
			r.Stop()
			return nil, err
		}
	}
	return r, nil
}

func (r *directRunner) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *directRunner) Stop() {
	r.cancel()
	r.mu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.mu.Unlock()
	r.wg.Wait()
}

func encodeDirectProbe(psk string, msgType byte, probeID uint64, sentNano int64) []byte {
	out := make([]byte, 52)
	out[0] = authMagic0
	out[1] = authMagic1
	out[2] = authVer
	out[3] = msgType
	binary.BigEndian.PutUint64(out[4:12], probeID)
	binary.BigEndian.PutUint64(out[12:20], uint64(sentNano))
	copy(out[20:52], computeHMAC(psk, out[:20]))
	return out
}

func decodeDirectProbe(psk string, pkt []byte, expectType byte) (uint64, int64, bool) {
	if len(pkt) != 52 {
		return 0, 0, false
	}
	if pkt[0] != authMagic0 || pkt[1] != authMagic1 || pkt[2] != authVer || pkt[3] != expectType {
		return 0, 0, false
	}
	if !verifyHMAC(psk, pkt[20:52], pkt[:20]) {
		return 0, 0, false
	}
	return binary.BigEndian.Uint64(pkt[4:12]), int64(binary.BigEndian.Uint64(pkt[12:20])), true
}

func (r *directRunner) startProbeEchoListener(port int) error {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("direct probe listener on :%d: %w", port, err)
	}
	tuneUDPSocket(conn, r.preset.SockBufBytes)
	r.addCloser(conn)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 256)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], 0x11); ok {
				resp := encodeDirectProbe(r.cfg.PSK, 0x12, probeID, sentNano)
				_, _ = conn.WriteToUDP(resp, from)
			}
		}
	}()
	return nil
}

func (r *directRunner) startUDPForwarder() error {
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
		return fmt.Errorf("direct udp listen :%d: %w", r.cfg.ListenPort, err)
	}
	tuneUDPSocket(listenConn, r.preset.SockBufBytes)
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
		buf := make([]byte, maxDatagramSize)
		for {
			n, clientAddr, err := listenConn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			r.stats.rxBytes.Add(int64(n))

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
				tuneUDPSocket(remoteConn, r.preset.SockBufBytes)
				sess = &udpNATSession{
					clientAddr: clientAddr,
					remoteConn: remoteConn,
				}
				sess.lastActive.Store(time.Now().UnixNano())
				sessMu.Lock()
				sessions[key] = sess
				sessMu.Unlock()

				r.wg.Add(1)
				go func(s *udpNATSession) {
					defer r.wg.Done()
					rb := make([]byte, maxDatagramSize)
					for {
						rn, rerr := s.remoteConn.Read(rb)
						if rerr != nil {
							return
						}
						s.lastActive.Store(time.Now().UnixNano())
						r.stats.txBytes.Add(int64(rn))
						_, _ = listenConn.WriteToUDP(rb[:rn], s.clientAddr)
					}
				}(sess)
			}

			sess.lastActive.Store(time.Now().UnixNano())
			_, _ = sess.remoteConn.Write(buf[:n])
		}
	}()
	return nil
}

func (r *directRunner) startTCPForwarder() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return fmt.Errorf("direct tcp listen :%d: %w", r.cfg.ListenPort, err)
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
			tuneTCPConn(clientConn, r.preset.NoDelay, r.preset.SockBufBytes)
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer c.Close()
				dialer := &net.Dialer{Timeout: 8 * time.Second}
				remote, err := dialer.DialContext(r.ctx, "tcp", target)
				if err != nil {
					r.stats.setError("direct dial tcp: " + err.Error())
					return
				}
				defer remote.Close()
				tuneTCPConn(remote, r.preset.NoDelay, r.preset.SockBufBytes)
				if r.cfg.SendProxyProtocol {
					if wErr := WriteProxyProtoHeader(remote, c.RemoteAddr(), c.LocalAddr(), r.cfg.ProxyProtocolVersion); wErr != nil {
						r.stats.setError("proxy protocol header write: " + wErr.Error())
						return
					}
				}
				done := make(chan struct{}, 2)
				go func() {
					n, _ := io.Copy(remote, c)
					if n > 0 {
						r.stats.rxBytes.Add(n)
						r.stats.setError("")
					}
					if cw, ok := remote.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				go func() {
					n, _ := io.Copy(c, remote)
					if n > 0 {
						r.stats.txBytes.Add(n)
					}
					if cw, ok := c.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				select {
				case <-done:
				case <-r.ctx.Done():
				}
				_ = c.Close()
				_ = remote.Close()
				<-done
			}(clientConn)
		}
	}()
	return nil
}

func (r *directRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	if count <= 0 {
		count = 4
	}
	if r.cfg.TransportPort <= 0 || r.carryTCP {
		target := net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TargetPort))
		samples := make([]float64, 0, count)
		for i := 0; i < count; i++ {
			start := time.Now()
			dialer := &net.Dialer{Timeout: timeout}
			conn, err := dialer.DialContext(ctx, "tcp", target)
			if err != nil {
				continue
			}
			_ = conn.Close()
			samples = append(samples, float64(time.Since(start).Microseconds())/1000.0)
		}
		if len(samples) > 0 {
			avg, jitter := computeRTTAndJitter(samples)
			return avg, jitter, float64(count-len(samples)) / float64(count) * 100.0, nil
		}
		if r.cfg.TransportPort <= 0 {
			return 0, 0, 100, fmt.Errorf("direct tcp target %s unreachable", target)
		}
	}

	targetAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TransportPort)))
	if err != nil {
		return 0, 0, 100, err
	}
	conn, err := net.DialUDP("udp", nil, targetAddr)
	if err != nil {
		return 0, 0, 100, err
	}
	defer conn.Close()

	samples := make([]float64, 0, count)
	buf := make([]byte, 128)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		pkt := encodeDirectProbe(r.cfg.PSK, 0x11, probeID, sentNano)
		if _, err := conn.Write(pkt); err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		if rID, rSent, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], 0x12); ok && rID == probeID {
			samples = append(samples, float64(time.Now().UnixNano()-rSent)/1e6)
		}
	}
	if len(samples) == 0 {
		return 0, 0, 100, fmt.Errorf("no probe reply from %s:%d", r.cfg.PeerHost, r.cfg.TransportPort)
	}
	avg, jitter := computeRTTAndJitter(samples)
	return avg, jitter, float64(count-len(samples)) / float64(count) * 100.0, nil
}

func (r *directRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	avg, jitter, loss, err := r.Probe(ctx, 3, timeout)
	if err != nil {
		return LinkTestResult{
			Reachable:      false,
			TargetPortOpen: false,
			PacketLoss:     100,
			Error:          err.Error(),
		}
	}
	targetOpen := true
	errMsg := ""
	if r.carryTCP {
		target := net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TargetPort))
		c, dErr := net.DialTimeout("tcp", target, timeout)
		if dErr != nil {
			targetOpen = false
			errMsg = dErr.Error()
		} else {
			if r.cfg.SendProxyProtocol || r.cfg.TargetAcceptProxyProtocol {
				_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_ = WriteProxyProtoHeader(c, c.LocalAddr(), c.RemoteAddr(), r.cfg.ProxyProtocolVersion)
			}
			_ = c.Close()
		}
	}
	return LinkTestResult{
		Reachable:      true,
		TargetPortOpen: targetOpen,
		LatencyMs:      math.Round(avg*100) / 100,
		JitterMs:       math.Round(jitter*100) / 100,
		PacketLoss:     math.Round(loss*100) / 100,
		Error:          errMsg,
		Detail:         fmt.Sprintf("Direct link to %s:%d (RTT %.1f ms, open=%v)", r.cfg.PeerHost, r.cfg.TargetPort, avg, targetOpen),
	}
}
