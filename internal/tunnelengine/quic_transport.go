package tunnelengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"mixgate/internal/agenthub"
)

const quicALPN = "mixgate-quic"

type quicStreamNetConn struct {
	stream *quic.Stream
	local  net.Addr
	remote net.Addr
}

func (c *quicStreamNetConn) Read(p []byte) (int, error)         { return c.stream.Read(p) }
func (c *quicStreamNetConn) Write(p []byte) (int, error)        { return c.stream.Write(p) }
func (c *quicStreamNetConn) Close() error                       { return c.stream.Close() }
func (c *quicStreamNetConn) CloseWrite() error                  { return c.stream.Close() }
func (c *quicStreamNetConn) LocalAddr() net.Addr                { return c.local }
func (c *quicStreamNetConn) RemoteAddr() net.Addr               { return c.remote }
func (c *quicStreamNetConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamNetConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamNetConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type quicReverseRunner struct {
	cfg      agenthub.SyncTunnelItem
	preset   PresetParams
	carryTCP bool
	carryUDP bool
	stats    *tunnelRuntimeStats
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	closeMu  sync.Mutex
	closers  []io.Closer

	connMu sync.RWMutex
	conns  []*quic.Conn
	rrIdx  atomic.Uint64
}

func startQUICReverseTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("quic tunnel requires transport_port")
	}
	preset := ResolvePreset(cfg)
	carryTCP, carryUDP := EffectiveCarryFlags(cfg)
	ctx, cancel := context.WithCancel(parent)
	r := &quicReverseRunner{
		cfg:      cfg,
		preset:   preset,
		carryTCP: carryTCP,
		carryUDP: carryUDP,
		stats:    stats,
		ctx:      ctx,
		cancel:   cancel,
	}
	if cfg.Role == "iran" {
		if err := r.startIranServer(); err != nil {
			r.Stop()
			return nil, err
		}
		return r, nil
	}
	if err := r.startForeignClient(); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func (r *quicReverseRunner) addCloser(c io.Closer) {
	r.closeMu.Lock()
	r.closers = append(r.closers, c)
	r.closeMu.Unlock()
}

func (r *quicReverseRunner) Stop() {
	r.cancel()
	r.closeMu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.closeMu.Unlock()

	r.connMu.Lock()
	for _, qc := range r.conns {
		if qc != nil {
			_ = qc.CloseWithError(0, "tunnel stopped")
		}
	}
	r.conns = nil
	r.connMu.Unlock()
	r.stats.activeConns.Store(0)
	r.wg.Wait()
}

func (r *quicReverseRunner) quicConfig() *quic.Config {
	hb := time.Duration(r.preset.HeartbeatSec) * time.Second
	if hb < 5*time.Second {
		hb = 5 * time.Second
	}
	return &quic.Config{
		KeepAlivePeriod: hb,
		MaxIdleTimeout:  hb * 4,
		MaxIncomingStreams: 4096,
	}
}

func (r *quicReverseRunner) isTrafficLimitReached() bool {
	if r.cfg.TrafficLimitBytes <= 0 {
		return false
	}
	return r.stats.rxBytes.Load()+r.stats.txBytes.Load() >= r.cfg.TrafficLimitBytes
}

func (r *quicReverseRunner) startIranServer() error {
	tlsCfg, err := loadOrGenerateTLSConfigWithPEM(r.cfg.TLSCertPEM, r.cfg.TLSKeyPEM, r.cfg.TLSCertPath, r.cfg.TLSKeyPath, r.cfg.SNI, []string{quicALPN})
	if err != nil {
		return fmt.Errorf("quic tls config: %w", err)
	}
	addr := fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort)
	ln, err := quic.ListenAddr(addr, tlsCfg, r.quicConfig())
	if err != nil {
		return fmt.Errorf("udp_quic carrier listen :%d: %w", r.cfg.TransportPort, err)
	}
	r.addCloser(ln)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			qc, aErr := ln.Accept(r.ctx)
			if aErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			r.wg.Add(1)
			go func(conn *quic.Conn) {
				defer r.wg.Done()
				r.acceptIranConn(conn)
			}(qc)
		}
	}()

	if r.carryTCP {
		if err := r.startIranTCPListener(); err != nil {
			return err
		}
	}
	if r.carryUDP {
		if err := r.startIranUDPListener(); err != nil {
			return err
		}
	}
	return nil
}

func (r *quicReverseRunner) acceptIranConn(qc *quic.Conn) {
	authCtx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
	authStream, err := qc.AcceptStream(authCtx)
	cancel()
	if err != nil {
		_ = qc.CloseWithError(1, "auth stream timeout")
		return
	}
	authNC := &quicStreamNetConn{stream: authStream, local: qc.LocalAddr(), remote: qc.RemoteAddr()}
	if err := serverAuthHandshake(authNC, r.cfg.PSK); err != nil {
		_ = authStream.Close()
		_ = qc.CloseWithError(2, "auth failed")
		r.stats.setError("authentication token mismatch")
		return
	}
	_ = authStream.Close()

	r.connMu.Lock()
	r.conns = append(r.conns, qc)
	r.stats.activeConns.Store(int64(len(r.conns)))
	r.connMu.Unlock()

	select {
	case <-r.ctx.Done():
		_ = qc.CloseWithError(0, "shutdown")
	case <-qc.Context().Done():
	}

	r.connMu.Lock()
	filtered := r.conns[:0]
	for _, existing := range r.conns {
		if existing != qc && existing.Context().Err() == nil {
			filtered = append(filtered, existing)
		}
	}
	r.conns = filtered
	r.stats.activeConns.Store(int64(len(r.conns)))
	r.connMu.Unlock()
}

func (r *quicReverseRunner) pickConn() *quic.Conn {
	r.connMu.RLock()
	defer r.connMu.RUnlock()
	n := len(r.conns)
	if n == 0 {
		return nil
	}
	start := int(r.rrIdx.Add(1) % uint64(n))
	for i := 0; i < n; i++ {
		qc := r.conns[(start+i)%n]
		if qc != nil && qc.Context().Err() == nil {
			return qc
		}
	}
	return nil
}

func (r *quicReverseRunner) acquireIranStream(ctx context.Context, cmd byte) (net.Conn, error) {
	qc := r.pickConn()
	if qc == nil {
		return nil, fmt.Errorf("listening on :%d, waiting for kharej QUIC carrier on UDP :%d", r.cfg.ListenPort, r.cfg.TransportPort)
	}
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := qc.OpenStreamSync(openCtx)
	if err != nil {
		return nil, err
	}
	nc := &quicStreamNetConn{stream: st, local: qc.LocalAddr(), remote: qc.RemoteAddr()}
	if err := writeAll(nc, []byte{cmd}); err != nil {
		_ = nc.Close()
		return nil, err
	}
	return nc, nil
}

func (r *quicReverseRunner) startIranTCPListener() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return fmt.Errorf("udp_quic tcp listen :%d: %w", r.cfg.ListenPort, err)
	}
	r.addCloser(ln)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			userConn, aErr := ln.Accept()
			if aErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if r.isTrafficLimitReached() {
				r.stats.setError("traffic limit reached")
				_ = userConn.Close()
				continue
			}
			tuneTCPConn(userConn, r.preset.NoDelay, r.preset.SockBufBytes)
			r.wg.Add(1)
			go func(uc net.Conn) {
				defer r.wg.Done()
				defer uc.Close()
				stream, sErr := r.acquireIranStream(r.ctx, streamTCP)
				if sErr != nil {
					r.stats.setError(sErr.Error())
					return
				}
				defer stream.Close()
				if r.cfg.SendProxyProtocol {
					if wErr := WriteProxyProtoHeader(stream, uc.RemoteAddr(), uc.LocalAddr(), r.cfg.ProxyProtocolVersion); wErr != nil {
						r.stats.setError("proxy protocol header write: " + wErr.Error())
						return
					}
				}
				bridgeTCPWithStats(r.ctx, uc, stream, r.stats)
			}(userConn)
		}
	}()
	return nil
}

func (r *quicReverseRunner) startIranUDPListener() error {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	uConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("udp_quic udp listen :%d: %w", r.cfg.ListenPort, err)
	}
	tuneUDPSocket(uConn, r.preset.SockBufBytes)
	r.addCloser(uConn)

	var sessMu sync.RWMutex
	sessions := make(map[string]*udpStreamEntry)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				sessMu.Lock()
				for k, e := range sessions {
					_ = e.stream.Close()
					delete(sessions, k)
				}
				sessMu.Unlock()
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
				sessMu.Lock()
				for k, e := range sessions {
					if e.lastActive.Load() < cutoff {
						_ = e.stream.Close()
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
			n, clientAddr, rErr := uConn.ReadFromUDP(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if r.isTrafficLimitReached() {
				r.stats.setError("traffic limit reached")
				continue
			}
			key := clientAddr.String()
			sessMu.RLock()
			entry, ok := sessions[key]
			sessMu.RUnlock()

			if !ok {
				st, aErr := r.acquireIranStream(r.ctx, streamUDP)
				if aErr != nil {
					r.stats.setError(aErr.Error())
					continue
				}
				entry = &udpStreamEntry{stream: st}
				entry.lastActive.Store(time.Now().UnixNano())
				sessMu.Lock()
				sessions[key] = entry
				sessMu.Unlock()

				r.wg.Add(1)
				go func(sessKey string, cAddr *net.UDPAddr, ent *udpStreamEntry) {
					defer r.wg.Done()
					defer func() {
						sessMu.Lock()
						if cur, exists := sessions[sessKey]; exists && cur == ent {
							delete(sessions, sessKey)
						}
						sessMu.Unlock()
						_ = ent.stream.Close()
					}()
					rb := make([]byte, maxDatagramSize)
					for {
						pkt, perr := readFramedDatagram(ent.stream, rb)
						if perr != nil {
							return
						}
						ent.lastActive.Store(time.Now().UnixNano())
						r.stats.txBytes.Add(int64(len(pkt)))
						_, _ = uConn.WriteToUDP(pkt, cAddr)
					}
				}(key, clientAddr, entry)
			}

			entry.lastActive.Store(time.Now().UnixNano())
			r.stats.rxBytes.Add(int64(n))
			entry.writeMu.Lock()
			wErr := writeFramedDatagram(entry.stream, buf[:n])
			entry.writeMu.Unlock()
			if wErr != nil {
				_ = entry.stream.Close()
				sessMu.Lock()
				if cur, exists := sessions[key]; exists && cur == entry {
					delete(sessions, key)
				}
				sessMu.Unlock()
			}
		}
	}()
	return nil
}

func (r *quicReverseRunner) startForeignClient() error {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		r.stats.setError(err.Error())
		return err
	}
	target := net.JoinHostPort(peerHost, fmt.Sprintf("%d", r.cfg.TransportPort))
	conns := r.preset.MuxConns
	if conns < 1 {
		conns = 1
	}
	for i := 0; i < conns; i++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.maintainForeignQUIC(target)
		}()
	}
	return nil
}

func (r *quicReverseRunner) maintainForeignQUIC(target string) {
	backoff := 200 * time.Millisecond
	tlsCfg, tlsErr := BuildTunnelClientTLSConfig(r.cfg, []string{quicALPN})
	if tlsErr != nil {
		r.stats.setError(FormatDialError("udp_quic", target, tlsErr))
		return
	}

	for {
		if r.ctx.Err() != nil {
			return
		}
		dialCtx, cancel := context.WithTimeout(r.ctx, 8*time.Second)
		qc, err := quic.DialAddr(dialCtx, target, tlsCfg, r.quicConfig())
		cancel()
		if err != nil {
			r.stats.setError(FormatDialError("udp_quic", target, err))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			if backoff < 6*time.Second {
				backoff *= 2
			}
			continue
		}

		openCtx, oCancel := context.WithTimeout(r.ctx, 6*time.Second)
		authStream, aErr := qc.OpenStreamSync(openCtx)
		oCancel()
		if aErr != nil {
			_ = qc.CloseWithError(1, "auth open failed")
			r.stats.setError(FormatDialError("udp_quic", target, aErr))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			continue
		}
		authNC := &quicStreamNetConn{stream: authStream, local: qc.LocalAddr(), remote: qc.RemoteAddr()}
		if hErr := clientAuthHandshake(authNC, r.cfg.PSK); hErr != nil {
			_ = authStream.Close()
			_ = qc.CloseWithError(2, "auth failed")
			r.stats.setError(FormatDialError("udp_quic", target, hErr))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			continue
		}
		_ = authStream.Close()
		r.stats.setError("")
		r.stats.activeConns.Add(1)
		backoff = 200 * time.Millisecond

		for {
			st, accErr := qc.AcceptStream(r.ctx)
			if accErr != nil {
				break
			}
			nc := &quicStreamNetConn{stream: st, local: qc.LocalAddr(), remote: qc.RemoteAddr()}
			r.wg.Add(1)
			go func(stream net.Conn) {
				defer r.wg.Done()
				handleForeignStreamCommon(r.ctx, r.cfg, r.preset, r.carryTCP, r.carryUDP, r.stats, stream)
			}(nc)
		}
		r.stats.activeConns.Add(-1)
		_ = qc.CloseWithError(0, "reconnect")
	}
}

func (r *quicReverseRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	if count <= 0 {
		count = 4
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	stream, err := r.acquireIranStream(ctx, streamProbe)
	if err != nil {
		return 0, 0, 100, err
	}
	defer stream.Close()
	return runProbeOverStream(ctx, stream, count, timeout)
}

func (r *quicReverseRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	stream, err := r.acquireIranStream(ctx, streamLinkTest)
	if err != nil {
		return LinkTestResult{
			Reachable:  false,
			PacketLoss: 100,
			Error:      err.Error(),
		}
	}
	defer stream.Close()
	res := runLinkTestOverStream(stream, "udp_quic", r.cfg.TargetPort, timeout)
	res.LatencyMs = math.Round(res.LatencyMs*100) / 100
	return res
}
