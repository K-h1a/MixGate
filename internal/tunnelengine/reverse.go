package tunnelengine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"mixgate/internal/agenthub"
)

const (
	authMagic0 byte = 0x4D
	authMagic1 byte = 0x58
	authVer    byte = 0x02
	cmdAuthReq byte = 0xA1
	cmdAuthAck byte = 0xA2

	streamKeepalive byte = 0x00
	streamTCP       byte = 0x01
	streamUDP       byte = 0x02
	streamProbe     byte = 0x03
	streamLinkTest  byte = 0x04

	maxDatagramSize = 65507
)

func clientAuthHandshake(conn net.Conn, psk string) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	var req [52]byte
	req[0] = authMagic0
	req[1] = authMagic1
	req[2] = authVer
	req[3] = cmdAuthReq
	copy(req[4:20], nonce[:])
	sig := computeHMAC(psk, req[:20])
	copy(req[20:52], sig)

	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writeAll(conn, req[:]); err != nil {
		return err
	}
	var ack [36]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return err
	}
	if ack[0] != authMagic0 || ack[1] != authMagic1 || ack[2] != authVer || ack[3] != cmdAuthAck {
		return errors.New("invalid tunnel auth ack header")
	}
	if !verifyHMAC(psk, ack[4:36], []byte("ack"), nonce[:]) {
		return errors.New("invalid tunnel auth ack hmac")
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func serverAuthHandshake(conn net.Conn, psk string) error {
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	var req [52]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return err
	}
	if req[0] != authMagic0 || req[1] != authMagic1 || req[2] != authVer || req[3] != cmdAuthReq {
		return errors.New("invalid tunnel auth header")
	}
	if !verifyHMAC(psk, req[20:52], req[:20]) {
		return errors.New("invalid tunnel auth hmac")
	}
	var ack [36]byte
	ack[0] = authMagic0
	ack[1] = authMagic1
	ack[2] = authVer
	ack[3] = cmdAuthAck
	sig := computeHMAC(psk, []byte("ack"), req[4:20])
	copy(ack[4:36], sig)
	if err := writeAll(conn, ack[:]); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func newSMUXConfig(p PresetParams) *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = time.Duration(p.HeartbeatSec) * time.Second
	cfg.KeepAliveTimeout = time.Duration(p.HeartbeatSec*3) * time.Second
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = clampInt(p.SockBufBytes*2, 1<<20, 8<<20)
	cfg.MaxStreamBuffer = clampInt(p.SockBufBytes, 512<<10, 4<<20)
	return cfg
}

func kcpCryptBlock(psk string) (kcp.BlockCrypt, error) {
	sum := sha256.Sum256([]byte("mixgate-kcp-key:" + psk))
	return kcp.NewAESBlockCrypt(sum[:16])
}

func tuneKCPSession(sess *kcp.UDPSession, p PresetParams) {
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	if p.NoDelay {
		sess.SetNoDelay(1, 20, 2, 1)
	} else {
		sess.SetNoDelay(0, 40, 0, 0)
	}
	sess.SetWindowSize(1024, 1024)
	sess.SetACKNoDelay(true)
	sess.SetMtu(p.MTU)
	_ = sess.SetReadBuffer(p.SockBufBytes)
	_ = sess.SetWriteBuffer(p.SockBufBytes)
}

type udpStreamEntry struct {
	stream     net.Conn
	writeMu    sync.Mutex
	lastActive atomic.Int64
}

type reverseRunner struct {
	cfg          agenthub.SyncTunnelItem
	mode         string
	fallbackMode string
	preset       PresetParams
	carryTCP     bool
	carryUDP     bool
	isMux        bool

	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closers []io.Closer

	muxMu    sync.RWMutex
	sessions []*smux.Session
	rrIdx    atomic.Uint64

	poolCh chan net.Conn
}

func startReverseTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("reverse tunnel requires transport_port")
	}
	mode := NormalizeMode(cfg.Mode)
	fbMode := ""
	if cfg.FallbackMode != "" {
		cand := NormalizeMode(cfg.FallbackMode)
		if cand != mode && cand != "direct" && cand != "icmp" && cand != "udp" && cand != "udp_quic" {
			fbMode = cand
		}
	}
	preset := ResolvePreset(cfg)
	carryTCP, carryUDP := EffectiveCarryFlags(cfg)

	ctx, cancel := context.WithCancel(parent)
	r := &reverseRunner{
		cfg:          cfg,
		mode:         mode,
		fallbackMode: fbMode,
		preset:       preset,
		carryTCP:     carryTCP,
		carryUDP:     carryUDP,
		isMux:        IsMuxMode(mode),
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		poolCh:       make(chan net.Conn, preset.ChannelSize),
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

func (r *reverseRunner) addCloser(c io.Closer) {
	r.closeMu.Lock()
	r.closers = append(r.closers, c)
	r.closeMu.Unlock()
}

func (r *reverseRunner) isTrafficLimitReached() bool {
	if r.cfg.TrafficLimitBytes <= 0 {
		return false
	}
	return r.stats.rxBytes.Load()+r.stats.txBytes.Load() >= r.cfg.TrafficLimitBytes
}

func (r *reverseRunner) Stop() {
	r.cancel()
	r.closeMu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.closeMu.Unlock()

	r.muxMu.Lock()
	for _, s := range r.sessions {
		if s != nil {
			_ = s.Close()
		}
	}
	r.sessions = nil
	r.muxMu.Unlock()
	r.stats.activeConns.Store(0)

	for {
		select {
		case c := <-r.poolCh:
			if c != nil {
				_ = c.Close()
			}
		default:
			r.wg.Wait()
			return
		}
	}
}

func (r *reverseRunner) listenCarrierForMode(mode string, port int) (net.Listener, error) {
	addr := fmt.Sprintf("0.0.0.0:%d", port)
	switch mode {
	case "tcp", "tcpmux":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		if r.cfg.ObfsTLS {
			tlsCfg, terr := loadOrGenerateTLSConfigWithPEM(r.cfg.TLSCertPEM, r.cfg.TLSKeyPEM, r.cfg.TLSCertPath, r.cfg.TLSKeyPath, r.cfg.SNI, nil)
			if terr != nil {
				_ = ln.Close()
				return nil, terr
			}
			ln = tls.NewListener(ln, tlsCfg)
		}
		return ln, nil
	case "stealth":
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		tlsCfg, terr := loadOrGenerateTLSConfigWithPEM(r.cfg.TLSCertPEM, r.cfg.TLSKeyPEM, r.cfg.TLSCertPath, r.cfg.TLSKeyPath, r.cfg.SNI, nil)
		if terr != nil {
			_ = ln.Close()
			return nil, terr
		}
		return tls.NewListener(ln, tlsCfg), nil
	case "ws", "wsmux":
		return listenWebSocketWithTLS(addr, resolveWSPath(r.cfg), false, "", "", "", "", r.cfg.SNI)
	case "wss", "wssmux":
		return listenWebSocketWithTLS(addr, resolveWSPath(r.cfg), true, r.cfg.TLSCertPEM, r.cfg.TLSKeyPEM, r.cfg.TLSCertPath, r.cfg.TLSKeyPath, r.cfg.SNI)
	case "udp_kcp":
		block, err := kcpCryptBlock(r.cfg.PSK)
		if err != nil {
			return nil, err
		}
		ln, err := kcp.ListenWithOptions(addr, block, 10, 3)
		if err != nil {
			return nil, err
		}
		_ = ln.SetReadBuffer(r.preset.SockBufBytes)
		_ = ln.SetWriteBuffer(r.preset.SockBufBytes)
		return ln, nil
	default:
		return net.Listen("tcp", addr)
	}
}

func (r *reverseRunner) dialCarrierForMode(mode string, port int) (net.Conn, string, error) {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		return nil, "", err
	}
	target := net.JoinHostPort(peerHost, fmt.Sprintf("%d", port))
	dialTimeout := 8 * time.Second
	if r.cfg.DialTimeout > 0 {
		dialTimeout = time.Duration(r.cfg.DialTimeout) * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: time.Duration(r.preset.HeartbeatSec) * time.Second,
	}
	switch mode {
	case "tcp", "tcpmux":
		if r.cfg.ObfsTLS {
			tlsCfg, tErr := BuildTunnelClientTLSConfig(r.cfg, nil)
			if tErr != nil {
				return nil, target, tErr
			}
			c, dErr := tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
			return c, target, dErr
		}
		c, dErr := dialer.DialContext(r.ctx, "tcp", target)
		if dErr != nil {
			return nil, target, dErr
		}
		tuneTCPConn(c, r.preset.NoDelay, r.preset.SockBufBytes)
		return c, target, nil
	case "stealth":
		tlsCfg, tErr := BuildTunnelClientTLSConfig(r.cfg, nil)
		if tErr != nil {
			return nil, target, tErr
		}
		c, dErr := tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
		return c, target, dErr
	case "ws", "wsmux":
		c, dErr := dialWebSocketWithTLSConfig(r.ctx, target, resolveWSPath(r.cfg), false, r.cfg.SNI, nil)
		return c, target, dErr
	case "wss", "wssmux":
		tlsCfg, tErr := BuildTunnelClientTLSConfig(r.cfg, []string{"http/1.1"})
		if tErr != nil {
			return nil, target, tErr
		}
		c, dErr := dialWebSocketWithTLSConfig(r.ctx, target, resolveWSPath(r.cfg), true, r.cfg.SNI, tlsCfg)
		return c, target, dErr
	case "udp_kcp":
		block, bErr := kcpCryptBlock(r.cfg.PSK)
		if bErr != nil {
			return nil, target, bErr
		}
		sess, dErr := kcp.DialWithOptions(target, block, 10, 3)
		if dErr != nil {
			return nil, target, dErr
		}
		tuneKCPSession(sess, r.preset)
		return sess, target, nil
	default:
		c, dErr := dialer.DialContext(r.ctx, "tcp", target)
		if dErr != nil {
			return nil, target, dErr
		}
		tuneTCPConn(c, r.preset.NoDelay, r.preset.SockBufBytes)
		return c, target, nil
	}
}

func (r *reverseRunner) startIranServer() error {
	carrierLn, err := r.listenCarrierForMode(r.mode, r.cfg.TransportPort)
	if err != nil {
		return fmt.Errorf("%s carrier listen :%d: %w", r.mode, r.cfg.TransportPort, err)
	}
	r.addCloser(carrierLn)
	r.acceptLoop(carrierLn, r.mode, r.isMux)

	if r.fallbackMode != "" {
		fbPort := r.cfg.TransportPort
		if IsUDPCarrierMode(r.mode) == IsUDPCarrierMode(r.fallbackMode) {
			fbPort = r.cfg.TransportPort + 1
		}
		if fbPort <= 65535 {
			if fbLn, fbErr := r.listenCarrierForMode(r.fallbackMode, fbPort); fbErr == nil {
				r.addCloser(fbLn)
				r.acceptLoop(fbLn, r.fallbackMode, IsMuxMode(r.fallbackMode))
			}
		}
	}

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

func (r *reverseRunner) acceptLoop(ln net.Listener, mode string, useMux bool) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if kSess, ok := conn.(*kcp.UDPSession); ok {
				tuneKCPSession(kSess, r.preset)
			} else {
				tuneTCPConn(conn, r.preset.NoDelay, r.preset.SockBufBytes)
			}
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				r.acceptIranCarrier(c, mode, useMux)
			}(conn)
		}
	}()
}

func (r *reverseRunner) acceptIranCarrier(conn net.Conn, mode string, useMux bool) {
	if err := serverAuthHandshake(conn, r.cfg.PSK); err != nil {
		if mode == "stealth" {
			_ = conn.Close()
			return
		}
		r.stats.setError("authentication token mismatch from " + conn.RemoteAddr().String())
		_ = conn.Close()
		return
	}

	if useMux {
		sess, err := smux.Server(conn, newSMUXConfig(r.preset))
		if err != nil {
			_ = conn.Close()
			return
		}
		r.muxMu.Lock()
		r.sessions = append(r.sessions, sess)
		r.stats.activeConns.Store(int64(len(r.sessions) + len(r.poolCh)))
		r.muxMu.Unlock()
		r.stats.setError("")

		select {
		case <-r.ctx.Done():
			_ = sess.Close()
		case <-sess.CloseChan():
		}

		r.muxMu.Lock()
		filtered := r.sessions[:0]
		for _, s := range r.sessions {
			if s != sess && !s.IsClosed() {
				filtered = append(filtered, s)
			}
		}
		r.sessions = filtered
		r.stats.activeConns.Store(int64(len(r.sessions) + len(r.poolCh)))
		r.muxMu.Unlock()
		return
	}

	select {
	case r.poolCh <- conn:
		r.stats.activeConns.Store(int64(len(r.poolCh)))
		r.stats.setError("")
	case <-r.ctx.Done():
		_ = conn.Close()
	default:
		_ = conn.Close()
	}
}

func (r *reverseRunner) acquireIranStream(ctx context.Context, cmd byte) (net.Conn, error) {
	if sess := r.pickSMUXSession(); sess != nil {
		st, err := sess.OpenStream()
		if err != nil {
			return nil, err
		}
		if err := writeAll(st, []byte{cmd}); err != nil {
			_ = st.Close()
			return nil, err
		}
		return st, nil
	}

	if r.isMux && len(r.poolCh) == 0 {
		return nil, fmt.Errorf("listening on :%d, waiting for kharej reverse tunnel connection on :%d", r.cfg.ListenPort, r.cfg.TransportPort)
	}

	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case c := <-r.poolCh:
			r.stats.activeConns.Store(int64(len(r.poolCh)))
			if c == nil {
				continue
			}
			_ = c.SetWriteDeadline(time.Now().Add(4 * time.Second))
			err := writeAll(c, []byte{cmd})
			_ = c.SetWriteDeadline(time.Time{})
			if err != nil {
				_ = c.Close()
				continue
			}
			return c, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-r.ctx.Done():
			return nil, r.ctx.Err()
		case <-deadline.C:
			return nil, fmt.Errorf("listening on :%d, no ready reverse pool connection from kharej on :%d", r.cfg.ListenPort, r.cfg.TransportPort)
		}
	}
}

func (r *reverseRunner) pickSMUXSession() *smux.Session {
	r.muxMu.RLock()
	defer r.muxMu.RUnlock()
	n := len(r.sessions)
	if n == 0 {
		return nil
	}
	start := int(r.rrIdx.Add(1) % uint64(n))
	for i := 0; i < n; i++ {
		s := r.sessions[(start+i)%n]
		if s != nil && !s.IsClosed() {
			return s
		}
	}
	return nil
}

func (r *reverseRunner) startIranTCPListener() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return fmt.Errorf("%s tcp listen :%d: %w", r.mode, r.cfg.ListenPort, err)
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

func bridgeTCPWithStats(ctx context.Context, userConn, stream net.Conn, stats *tunnelRuntimeStats) {
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(stream, userConn)
		if n > 0 {
			stats.rxBytes.Add(n)
			stats.setError("")
		}
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(userConn, stream)
		if n > 0 {
			stats.txBytes.Add(n)
			stats.setError("")
		}
		if cw, ok := userConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	_ = userConn.Close()
	_ = stream.Close()
	<-done
}

func (r *reverseRunner) startIranUDPListener() error {
	addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	uConn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("%s udp listen :%d: %w", r.mode, r.cfg.ListenPort, err)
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

func writeFramedDatagram(w io.Writer, data []byte) error {
	if len(data) > maxDatagramSize {
		return errors.New("udp datagram too large")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(data)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return writeAll(w, data)
}

func readFramedDatagram(r io.Reader, buf []byte) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	pLen := int(binary.BigEndian.Uint16(hdr[:]))
	if pLen > len(buf) {
		return nil, errors.New("udp frame exceeds buffer")
	}
	if pLen > 0 {
		if _, err := io.ReadFull(r, buf[:pLen]); err != nil {
			return nil, err
		}
	}
	return buf[:pLen], nil
}

func (r *reverseRunner) startForeignClient() error {
	if _, err := resolvePeerHost(r.cfg.PeerHost); err != nil {
		r.stats.setError(err.Error())
		return err
	}
	if r.isMux {
		conns := r.preset.MuxConns
		if conns < 1 {
			conns = 1
		}
		for i := 0; i < conns; i++ {
			r.wg.Add(1)
			go func() {
				defer r.wg.Done()
				r.maintainForeignSMUX()
			}()
		}
		return nil
	}

	poolSize := r.preset.ConnectionPool
	if poolSize < 2 {
		poolSize = 2
	}
	for i := 0; i < poolSize; i++ {
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			r.maintainForeignPoolSlot()
		}()
	}
	return nil
}

func (r *reverseRunner) selectDialMode(failSince time.Time) (string, int) {
	if r.fallbackMode != "" && !failSince.IsZero() && time.Since(failSince) > 30*time.Second {
		fbPort := r.cfg.TransportPort
		if IsUDPCarrierMode(r.mode) == IsUDPCarrierMode(r.fallbackMode) {
			fbPort = r.cfg.TransportPort + 1
		}
		return r.fallbackMode, fbPort
	}
	return r.mode, r.cfg.TransportPort
}

func (r *reverseRunner) maintainForeignSMUX() {
	backoff := 200 * time.Millisecond
	var failSince time.Time
	for {
		if r.ctx.Err() != nil {
			return
		}
		activeMode, activePort := r.selectDialMode(failSince)
		conn, target, err := r.dialCarrierForMode(activeMode, activePort)
		if err != nil {
			if failSince.IsZero() {
				failSince = time.Now()
			}
			r.stats.setError(FormatDialError(activeMode, target, err))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			if backoff < 6*time.Second {
				backoff *= 2
			}
			continue
		}
		if err := clientAuthHandshake(conn, r.cfg.PSK); err != nil {
			_ = conn.Close()
			if failSince.IsZero() {
				failSince = time.Now()
			}
			r.stats.setError(FormatDialError(activeMode, target, err))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			if backoff < 6*time.Second {
				backoff *= 2
			}
			continue
		}
		failSince = time.Time{}
		backoff = 200 * time.Millisecond
		r.stats.setError("")

		if !IsMuxMode(activeMode) {
			r.stats.activeConns.Add(1)
			cmd, ok := r.waitPoolCommand(conn)
			r.stats.activeConns.Add(-1)
			if !ok {
				_ = conn.Close()
				continue
			}
			r.wg.Add(1)
			go func(c net.Conn, command byte) {
				defer r.wg.Done()
				dispatchForeignCommandCommon(r.ctx, r.cfg, r.preset, r.carryTCP, r.carryUDP, r.stats, c, command)
			}(conn, cmd)
			continue
		}

		sess, err := smux.Client(conn, newSMUXConfig(r.preset))
		if err != nil {
			_ = conn.Close()
			continue
		}
		r.stats.activeConns.Add(1)
		go func(s *smux.Session) {
			<-r.ctx.Done()
			_ = s.Close()
		}(sess)

		for {
			st, aErr := sess.AcceptStream()
			if aErr != nil {
				break
			}
			r.wg.Add(1)
			go func(stream net.Conn) {
				defer r.wg.Done()
				handleForeignStreamCommon(r.ctx, r.cfg, r.preset, r.carryTCP, r.carryUDP, r.stats, stream)
			}(st)
		}
		r.stats.activeConns.Add(-1)
		_ = sess.Close()
	}
}

func (r *reverseRunner) maintainForeignPoolSlot() {
	backoff := 200 * time.Millisecond
	var failSince time.Time
	for {
		if r.ctx.Err() != nil {
			return
		}
		activeMode, activePort := r.selectDialMode(failSince)
		conn, target, err := r.dialCarrierForMode(activeMode, activePort)
		if err != nil {
			if failSince.IsZero() {
				failSince = time.Now()
			}
			r.stats.setError(FormatDialError(activeMode, target, err))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			if backoff < 6*time.Second {
				backoff *= 2
			}
			continue
		}
		if err := clientAuthHandshake(conn, r.cfg.PSK); err != nil {
			_ = conn.Close()
			if failSince.IsZero() {
				failSince = time.Now()
			}
			r.stats.setError(FormatDialError(activeMode, target, err))
			if !sleepCtx(r.ctx, backoff) {
				return
			}
			if backoff < 6*time.Second {
				backoff *= 2
			}
			continue
		}
		failSince = time.Time{}
		backoff = 200 * time.Millisecond
		r.stats.setError("")

		r.stats.activeConns.Add(1)
		cmd, ok := r.waitPoolCommand(conn)
		r.stats.activeConns.Add(-1)
		if !ok {
			_ = conn.Close()
			continue
		}
		r.wg.Add(1)
		go func(c net.Conn, command byte) {
			defer r.wg.Done()
			dispatchForeignCommandCommon(r.ctx, r.cfg, r.preset, r.carryTCP, r.carryUDP, r.stats, c, command)
		}(conn, cmd)
	}
}

func (r *reverseRunner) waitPoolCommand(conn net.Conn) (byte, bool) {
	go func() {
		<-r.ctx.Done()
		_ = conn.Close()
	}()
	var b [1]byte
	for {
		_ = conn.SetReadDeadline(time.Now().Add(time.Duration(r.preset.HeartbeatSec*4) * time.Second))
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, false
		}
		if b[0] == streamKeepalive {
			continue
		}
		_ = conn.SetReadDeadline(time.Time{})
		return b[0], true
	}
}

func handleForeignStreamCommon(ctx context.Context, cfg agenthub.SyncTunnelItem, preset PresetParams, carryTCP, carryUDP bool, stats *tunnelRuntimeStats, stream net.Conn) {
	var b [1]byte
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(stream, b[:]); err != nil {
		_ = stream.Close()
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	dispatchForeignCommandCommon(ctx, cfg, preset, carryTCP, carryUDP, stats, stream, b[0])
}

func dispatchForeignCommandCommon(ctx context.Context, cfg agenthub.SyncTunnelItem, preset PresetParams, carryTCP, carryUDP bool, stats *tunnelRuntimeStats, stream net.Conn, cmd byte) {
	defer stream.Close()
	targetAddr := net.JoinHostPort(resolveTargetHost(cfg), fmt.Sprintf("%d", cfg.TargetPort))

	switch cmd {
	case streamTCP:
		dialer := &net.Dialer{Timeout: 8 * time.Second}
		localConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			stats.setError("dial local tcp " + targetAddr + ": " + err.Error())
			return
		}
		defer localConn.Close()
		tuneTCPConn(localConn, preset.NoDelay, preset.SockBufBytes)
		bridgeTCPWithStats(ctx, stream, localConn, stats)

	case streamUDP:
		udpAddr, err := net.ResolveUDPAddr("udp", targetAddr)
		if err != nil {
			return
		}
		localUDP, err := net.DialUDP("udp", nil, udpAddr)
		if err != nil {
			stats.setError("dial local udp " + targetAddr + ": " + err.Error())
			return
		}
		defer localUDP.Close()
		tuneUDPSocket(localUDP, preset.SockBufBytes)

		done := make(chan struct{}, 2)
		go func() {
			rb := make([]byte, maxDatagramSize)
			for {
				pkt, rErr := readFramedDatagram(stream, rb)
				if rErr != nil {
					done <- struct{}{}
					return
				}
				stats.rxBytes.Add(int64(len(pkt)))
				if _, wErr := localUDP.Write(pkt); wErr != nil {
					done <- struct{}{}
					return
				}
			}
		}()
		go func() {
			rb := make([]byte, maxDatagramSize)
			for {
				_ = localUDP.SetReadDeadline(time.Now().Add(2 * time.Minute))
				n, rErr := localUDP.Read(rb)
				if rErr != nil {
					done <- struct{}{}
					return
				}
				stats.txBytes.Add(int64(len(rb[:n])))
				if wErr := writeFramedDatagram(stream, rb[:n]); wErr != nil {
					done <- struct{}{}
					return
				}
			}
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
		_ = localUDP.Close()
		_ = stream.Close()
		<-done

	case streamProbe:
		var pkt [16]byte
		for {
			_ = stream.SetReadDeadline(time.Now().Add(8 * time.Second))
			if _, err := io.ReadFull(stream, pkt[:]); err != nil {
				return
			}
			if err := writeAll(stream, pkt[:]); err != nil {
				return
			}
		}

	case streamLinkTest:
		var pkt [16]byte
		_ = stream.SetReadDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.ReadFull(stream, pkt[:]); err != nil {
			return
		}
		open, errMsg := checkLocalTargetPort(targetAddr, carryTCP, carryUDP, cfg.TargetAcceptProxyProtocol || cfg.SendProxyProtocol, cfg.ProxyProtocolVersion)
		errBytes := []byte(errMsg)
		if len(errBytes) > 512 {
			errBytes = errBytes[:512]
		}
		resp := make([]byte, 16+1+2+len(errBytes))
		copy(resp[0:16], pkt[:])
		if open {
			resp[16] = 1
		}
		binary.BigEndian.PutUint16(resp[17:19], uint16(len(errBytes)))
		copy(resp[19:], errBytes)
		_ = writeAll(stream, resp)
	}
}

func checkLocalTargetPort(targetAddr string, carryTCP, carryUDP bool, useProxyProto bool, ppVersion int) (bool, string) {
	if carryTCP {
		c, err := net.DialTimeout("tcp", targetAddr, 1500*time.Millisecond)
		if err != nil {
			return false, fmt.Sprintf("kharej target %s unreachable: %v", targetAddr, err)
		}
		if useProxyProto {
			_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_ = WriteProxyProtoHeader(c, c.LocalAddr(), c.RemoteAddr(), ppVersion)
		}
		_ = c.Close()
		return true, ""
	}
	if carryUDP {
		uAddr, err := net.ResolveUDPAddr("udp", targetAddr)
		if err != nil {
			return false, err.Error()
		}
		c, err := net.DialUDP("udp", nil, uAddr)
		if err != nil {
			return false, fmt.Sprintf("kharej udp target %s error: %v", targetAddr, err)
		}
		_ = c.Close()
		return true, ""
	}
	return true, ""
}

func runProbeOverStream(ctx context.Context, stream net.Conn, count int, timeout time.Duration) (float64, float64, float64, error) {
	samples := make([]float64, 0, count)
	var req, resp [16]byte
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		binary.BigEndian.PutUint64(req[0:8], probeID)
		binary.BigEndian.PutUint64(req[8:16], uint64(sentNano))

		_ = stream.SetDeadline(time.Now().Add(timeout))
		if err := writeAll(stream, req[:]); err != nil {
			continue
		}
		if _, err := io.ReadFull(stream, resp[:]); err != nil {
			continue
		}
		if binary.BigEndian.Uint64(resp[0:8]) == probeID {
			rttMs := float64(time.Now().UnixNano()-sentNano) / 1e6
			samples = append(samples, rttMs)
		}
	}

	if len(samples) == 0 {
		return 0, 0, 100, errors.New("tunnel probe timed out")
	}
	avgMs, jitterMs := computeRTTAndJitter(samples)
	loss := float64(count-len(samples)) / float64(count) * 100.0
	return avgMs, jitterMs, loss, nil
}

func runLinkTestOverStream(stream net.Conn, mode string, targetPort int, timeout time.Duration) LinkTestResult {
	var req [16]byte
	probeID := uint64(time.Now().UnixNano())
	sentNano := time.Now().UnixNano()
	binary.BigEndian.PutUint64(req[0:8], probeID)
	binary.BigEndian.PutUint64(req[8:16], uint64(sentNano))

	_ = stream.SetDeadline(time.Now().Add(timeout))
	if err := writeAll(stream, req[:]); err != nil {
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: err.Error()}
	}
	var hdr [19]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: err.Error()}
	}
	rttMs := float64(time.Now().UnixNano()-sentNano) / 1e6
	targetOpen := hdr[16] == 1
	errLen := int(binary.BigEndian.Uint16(hdr[17:19]))
	errMsg := ""
	if errLen > 0 && errLen <= 1024 {
		eb := make([]byte, errLen)
		if _, err := io.ReadFull(stream, eb); err == nil {
			errMsg = string(eb)
		}
	}
	detail := fmt.Sprintf("Tunnel carrier %s active (RTT %.1f ms); Kharej target :%d open=%v", mode, rttMs, targetPort, targetOpen)
	if !targetOpen && errMsg != "" {
		detail = errMsg
	}
	return LinkTestResult{
		Reachable:      true,
		TargetPortOpen: targetOpen,
		LatencyMs:      math.Round(rttMs*100) / 100,
		JitterMs:       0,
		PacketLoss:     0,
		Error:          errMsg,
		Detail:         detail,
	}
}

func (r *reverseRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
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

func (r *reverseRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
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
	return runLinkTestOverStream(stream, r.mode, r.cfg.TargetPort, timeout)
}

func computeRTTAndJitter(samples []float64) (float64, float64) {
	if len(samples) == 0 {
		return 0, 0
	}
	var sum float64
	for _, s := range samples {
		sum += s
	}
	avg := sum / float64(len(samples))
	if len(samples) < 2 {
		return avg, 0
	}
	var diffSum float64
	for i := 1; i < len(samples); i++ {
		diffSum += math.Abs(samples[i] - samples[i-1])
	}
	return avg, diffSum / float64(len(samples)-1)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
