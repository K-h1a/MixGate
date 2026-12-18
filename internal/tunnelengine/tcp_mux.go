package tunnelengine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type muxStream struct {
	conn    net.Conn
	writeMu sync.Mutex
}

func (s *muxStream) send(msgType byte, sessionID uint32, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeStreamFrame(s.conn, msgType, sessionID, payload)
}

type tcpMuxRunner struct {
	cfg     agenthub.SyncTunnelItem
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	closers []io.Closer

	poolMu  sync.RWMutex
	streams []*muxStream

	sessMu   sync.RWMutex
	addrToID map[string]uint32
	idToAddr map[uint32]*net.UDPAddr
	nextID   atomic.Uint32
	cConn    *net.UDPConn

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
}

func startTCPMux(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("tcp_mux requires transport_port")
	}
	ctx, cancel := context.WithCancel(parent)
	r := &tcpMuxRunner{
		cfg:          cfg,
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		addrToID:     make(map[string]uint32),
		idToAddr:     make(map[uint32]*net.UDPAddr),
		probeWaiters: make(map[uint64]chan int64),
	}

	if cfg.Role == "foreign" {
		if err := r.startForeignServer(); err != nil {
			r.Stop()
			return nil, err
		}
		return r, nil
	}

	if err := r.startIranClient(); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func (r *tcpMuxRunner) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *tcpMuxRunner) Stop() {
	r.cancel()
	r.mu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.mu.Unlock()

	r.poolMu.Lock()
	for _, s := range r.streams {
		if s != nil && s.conn != nil {
			_ = s.conn.Close()
		}
	}
	r.streams = nil
	r.poolMu.Unlock()

	r.wg.Wait()
}

func (r *tcpMuxRunner) startForeignServer() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort))
	if err != nil {
		return fmt.Errorf("tcp_mux listen :%d: %w", r.cfg.TransportPort, err)
	}
	if r.cfg.ObfsTLS {
		tlsCfg, terr := generateEphemeralTLSConfig()
		if terr != nil {
			_ = ln.Close()
			return terr
		}
		ln = tls.NewListener(ln, tlsCfg)
	}
	r.addCloser(ln)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				r.handleForeignStream(c)
			}(conn)
		}
	}()
	return nil
}

func (r *tcpMuxRunner) handleForeignStream(conn net.Conn) {
	defer conn.Close()
	go func() {
		<-r.ctx.Done()
		_ = conn.Close()
	}()

	ms := &muxStream{conn: conn}
	bufPtr := getPacketBuf()
	defer putPacketBuf(bufPtr)
	buf := *bufPtr

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	mType, _, payload, err := readStreamFrame(conn, buf)
	if err != nil || mType != msgHandshake || len(payload) != 40 {
		return
	}
	nonce := payload[:8]
	sig := payload[8:40]
	if !verifyHMAC(r.cfg.PSK, sig, []byte{msgHandshake}, nonce) {
		return
	}
	ackPayload := append(append([]byte{}, nonce...), computeHMAC(r.cfg.PSK, []byte{msgHandshakeAck}, nonce)...)
	if err := ms.send(msgHandshakeAck, 0, ackPayload); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	targetAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", r.cfg.TargetPort))
	if err != nil {
		return
	}

	var localMu sync.RWMutex
	localSockets := make(map[uint32]*net.UDPConn)
	defer func() {
		localMu.Lock()
		for id, sc := range localSockets {
			_ = sc.Close()
			delete(localSockets, id)
		}
		localMu.Unlock()
	}()

	for {
		msgType, sessID, data, err := readStreamFrame(conn, buf)
		if err != nil {
			return
		}
		switch msgType {
		case msgProbeReq:
			_ = ms.send(msgProbeResp, sessID, data)
		case msgData:
			r.stats.rxBytes.Add(int64(len(data)))
			localMu.RLock()
			lconn, exists := localSockets[sessID]
			localMu.RUnlock()
			if !exists {
				lc, derr := net.DialUDP("udp", nil, targetAddr)
				if derr != nil {
					continue
				}
				configureUDPSocketBuffers(lc)
				localMu.Lock()
				localSockets[sessID] = lc
				localMu.Unlock()
				lconn = lc

				go func(sid uint32, sc *net.UDPConn) {
					rbPtr := getPacketBuf()
					defer putPacketBuf(rbPtr)
					rb := *rbPtr
					for {
						_ = sc.SetReadDeadline(time.Now().Add(2 * time.Minute))
						rn, rerr := sc.Read(rb)
						if rerr != nil {
							localMu.Lock()
							delete(localSockets, sid)
							localMu.Unlock()
							_ = sc.Close()
							return
						}
						resp := clampPayloadMTU(rb[:rn], r.cfg.MTU)
						r.stats.txBytes.Add(int64(len(resp)))
						if serr := ms.send(msgData, sid, resp); serr != nil {
							return
						}
					}
				}(sessID, lc)
			}
			_, _ = lconn.Write(data)
		}
	}
}

func (r *tcpMuxRunner) startIranClient() error {
	cAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	cConn, err := net.ListenUDP("udp", cAddr)
	if err != nil {
		return fmt.Errorf("tcp_mux client listen :%d: %w", r.cfg.ListenPort, err)
	}
	configureUDPSocketBuffers(cConn)
	r.cConn = cConn
	r.addCloser(cConn)

	conns := r.cfg.MuxConns
	if conns <= 0 {
		conns = 4
	}
	if conns > 16 {
		conns = 16
	}
	r.streams = make([]*muxStream, conns)

	for i := 0; i < conns; i++ {
		r.wg.Add(1)
		go func(slot int) {
			defer r.wg.Done()
			r.maintainIranStream(slot)
		}(i)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		bufPtr := getPacketBuf()
		defer putPacketBuf(bufPtr)
		buf := *bufPtr
		for {
			n, clientAddr, err := cConn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			key := clientAddr.String()
			r.sessMu.RLock()
			sid, ok := r.addrToID[key]
			r.sessMu.RUnlock()
			if !ok {
				sid = r.nextID.Add(1)
				r.sessMu.Lock()
				r.addrToID[key] = sid
				r.idToAddr[sid] = clientAddr
				r.sessMu.Unlock()
			}
			stream := r.pickStream(sid)
			if stream == nil {
				continue
			}
			payload := clampPayloadMTU(buf[:n], r.cfg.MTU)
			r.stats.rxBytes.Add(int64(len(payload)))
			_ = stream.send(msgData, sid, payload)
		}
	}()

	return nil
}

func (r *tcpMuxRunner) maintainIranStream(slot int) {
	backoff := 300 * time.Millisecond
	target := net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TransportPort))
	for {
		if r.ctx.Err() != nil {
			return
		}
		conn, err := r.dialMuxStream(target)
		if err != nil {
			r.stats.setError("tcp_mux dial: " + err.Error())
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 10*time.Second {
					backoff *= 2
				}
			}
			continue
		}
		backoff = 300 * time.Millisecond

		ms := &muxStream{conn: conn}
		r.poolMu.Lock()
		if slot < len(r.streams) {
			r.streams[slot] = ms
		}
		r.poolMu.Unlock()

		r.readIranStreamLoop(ms)

		r.poolMu.Lock()
		if slot < len(r.streams) && r.streams[slot] == ms {
			r.streams[slot] = nil
		}
		r.poolMu.Unlock()
		_ = conn.Close()
	}
}

func (r *tcpMuxRunner) dialMuxStream(target string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: time.Duration(r.cfg.KeepaliveSec) * time.Second}
	var conn net.Conn
	var err error
	if r.cfg.ObfsTLS {
		conn, err = tls.DialWithDialer(dialer, "tcp", target, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
		})
	} else {
		conn, err = dialer.DialContext(r.ctx, "tcp", target)
	}
	if err != nil {
		return nil, err
	}

	nonce := randomNonce8()
	hsPayload := append(append([]byte{}, nonce...), computeHMAC(r.cfg.PSK, []byte{msgHandshake}, nonce)...)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writeStreamFrame(conn, msgHandshake, 0, hsPayload); err != nil {
		_ = conn.Close()
		return nil, err
	}
	buf := make([]byte, 128)
	mType, _, ackPayload, err := readStreamFrame(conn, buf)
	if err != nil || mType != msgHandshakeAck || len(ackPayload) != 40 {
		_ = conn.Close()
		return nil, errors.New("tcp_mux handshake failed")
	}
	if !verifyHMAC(r.cfg.PSK, ackPayload[8:40], []byte{msgHandshakeAck}, nonce) {
		_ = conn.Close()
		return nil, errors.New("tcp_mux invalid handshake hmac")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (r *tcpMuxRunner) readIranStreamLoop(ms *muxStream) {
	bufPtr := getPacketBuf()
	defer putPacketBuf(bufPtr)
	buf := *bufPtr

	for {
		msgType, sessID, payload, err := readStreamFrame(ms.conn, buf)
		if err != nil {
			return
		}
		switch msgType {
		case msgData:
			r.sessMu.RLock()
			dst := r.idToAddr[sessID]
			r.sessMu.RUnlock()
			if dst != nil && r.cConn != nil {
				r.stats.txBytes.Add(int64(len(payload)))
				_, _ = r.cConn.WriteToUDP(payload, dst)
			}
		case msgProbeResp:
			if len(payload) == 16 {
				probeID := binary.BigEndian.Uint64(payload[0:8])
				sentNano := int64(binary.BigEndian.Uint64(payload[8:16]))
				r.probeMu.Lock()
				ch, ok := r.probeWaiters[probeID]
				r.probeMu.Unlock()
				if ok {
					select {
					case ch <- sentNano:
					default:
					}
				}
			}
		}
	}
}

func (r *tcpMuxRunner) pickStream(sessionID uint32) *muxStream {
	r.poolMu.RLock()
	defer r.poolMu.RUnlock()
	n := len(r.streams)
	if n == 0 {
		return nil
	}
	start := int(sessionID) % n
	for i := 0; i < n; i++ {
		if s := r.streams[(start+i)%n]; s != nil {
			return s
		}
	}
	return nil
}

func (r *tcpMuxRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, error) {
	if count <= 0 {
		count = 5
	}
	stream := r.pickStream(0)
	if stream == nil {
		return 0, 100, errors.New("tcp_mux pool not connected")
	}

	received := 0
	var totalMs float64
	var probePayload [16]byte
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		binary.BigEndian.PutUint64(probePayload[0:8], probeID)
		binary.BigEndian.PutUint64(probePayload[8:16], uint64(sentNano))

		ch := make(chan int64, 1)
		r.probeMu.Lock()
		r.probeWaiters[probeID] = ch
		r.probeMu.Unlock()

		_ = stream.send(msgProbeReq, 0, probePayload[:])

		timer := time.NewTimer(timeout)
		select {
		case rs := <-ch:
			received++
			totalMs += float64(time.Now().UnixNano()-rs) / 1e6
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()

		r.probeMu.Lock()
		delete(r.probeWaiters, probeID)
		r.probeMu.Unlock()
	}

	if received == 0 {
		return 0, 100, errors.New("tcp_mux probe timed out")
	}
	return totalMs / float64(received), float64(count-received) / float64(count) * 100.0, nil
}
