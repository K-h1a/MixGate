package tunnelengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

type udpReverseRunner struct {
	cfg     agenthub.SyncTunnelItem
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	closers []io.Closer

	transportConn *net.UDPConn
	peerMu        sync.RWMutex
	peerAddr      *net.UDPAddr

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
}

func startUDPReverse(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("udp_reverse requires transport_port")
	}
	ctx, cancel := context.WithCancel(parent)
	r := &udpReverseRunner{
		cfg:          cfg,
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		probeWaiters: make(map[uint64]chan int64),
	}

	if cfg.Role == "foreign" {
		r.startForeignReverseClient()
		return r, nil
	}

	if err := r.startIranReverseServer(); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func (r *udpReverseRunner) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *udpReverseRunner) Stop() {
	r.cancel()
	r.mu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *udpReverseRunner) startIranReverseServer() error {
	tAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort))
	if err != nil {
		return err
	}
	tConn, err := net.ListenUDP("udp", tAddr)
	if err != nil {
		return fmt.Errorf("udp_reverse transport listen :%d: %w", r.cfg.TransportPort, err)
	}
	configureUDPSocketBuffers(tConn)
	r.transportConn = tConn
	r.addCloser(tConn)

	cAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	cConn, err := net.ListenUDP("udp", cAddr)
	if err != nil {
		return fmt.Errorf("udp_reverse client listen :%d: %w", r.cfg.ListenPort, err)
	}
	configureUDPSocketBuffers(cConn)
	r.addCloser(cConn)

	var sessMu sync.RWMutex
	addrToID := make(map[string]uint32)
	idToAddr := make(map[uint32]*net.UDPAddr)
	var nextID atomic.Uint32

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		bufPtr := getPacketBuf()
		defer putPacketBuf(bufPtr)
		buf := *bufPtr
		for {
			n, from, err := tConn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			pkt := buf[:n]
			if len(pkt) < 4 || pkt[0] != magicByte0 || pkt[1] != magicByte1 || pkt[2] != protoVer {
				continue
			}
			switch pkt[3] {
			case msgHandshake:
				nonce, ok := verifyReverseControl(r.cfg.PSK, pkt, msgHandshake)
				if !ok {
					continue
				}
				r.peerMu.Lock()
				r.peerAddr = from
				r.peerMu.Unlock()
				ack := encodeReverseHandshakeAck(r.cfg.PSK, nonce)
				_, _ = tConn.WriteToUDP(ack, from)
			case msgData:
				sessID, payload, ok := decodeReverseData(pkt)
				if !ok {
					continue
				}
				sessMu.RLock()
				dst := idToAddr[sessID]
				sessMu.RUnlock()
				if dst != nil {
					r.stats.txBytes.Add(int64(len(payload)))
					_, _ = cConn.WriteToUDP(payload, dst)
				}
			case msgProbeResp:
				probeID, sentNano, ok := decodeProbePacket(r.cfg.PSK, pkt, msgProbeResp)
				if !ok {
					continue
				}
				r.probeMu.Lock()
				ch, exists := r.probeWaiters[probeID]
				r.probeMu.Unlock()
				if exists {
					select {
					case ch <- sentNano:
					default:
					}
				}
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
			n, clientAddr, err := cConn.ReadFromUDP(buf)
			if err != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			r.peerMu.RLock()
			peer := r.peerAddr
			r.peerMu.RUnlock()
			if peer == nil {
				continue
			}

			key := clientAddr.String()
			sessMu.RLock()
			sid, ok := addrToID[key]
			sessMu.RUnlock()
			if !ok {
				sid = nextID.Add(1)
				sessMu.Lock()
				addrToID[key] = sid
				idToAddr[sid] = clientAddr
				sessMu.Unlock()
			}
			payload := clampPayloadMTU(buf[:n], r.cfg.MTU)
			r.stats.rxBytes.Add(int64(len(payload)))
			frame := encodeReverseData(sid, payload)
			_, _ = tConn.WriteToUDP(frame, peer)
		}
	}()

	return nil
}

func (r *udpReverseRunner) startForeignReverseClient() {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		backoff := 500 * time.Millisecond
		for {
			if r.ctx.Err() != nil {
				return
			}
			err := r.runForeignReverseSession()
			if err != nil && r.ctx.Err() == nil {
				r.stats.setError("udp_reverse reconnect: " + err.Error())
			}
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 15*time.Second {
					backoff *= 2
				}
			}
		}
	}()
}

func (r *udpReverseRunner) runForeignReverseSession() error {
	iranAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TransportPort)))
	if err != nil {
		return err
	}
	targetAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", r.cfg.TargetPort))
	if err != nil {
		return err
	}

	conn, err := net.DialUDP("udp", nil, iranAddr)
	if err != nil {
		return err
	}
	configureUDPSocketBuffers(conn)

	sessCtx, sessCancel := context.WithCancel(r.ctx)
	defer sessCancel()
	defer conn.Close()

	go func() {
		<-sessCtx.Done()
		_ = conn.Close()
	}()

	sendHandshake := func() {
		pkt := encodeReverseHandshake(r.cfg.PSK, randomNonce8())
		_, _ = conn.Write(pkt)
	}
	sendHandshake()

	keepalive := time.Duration(r.cfg.KeepaliveSec) * time.Second
	if keepalive < 5*time.Second {
		keepalive = 25 * time.Second
	}
	go func() {
		ticker := time.NewTicker(keepalive)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				sendHandshake()
			}
		}
	}()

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

	bufPtr := getPacketBuf()
	defer putPacketBuf(bufPtr)
	buf := *bufPtr

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		pkt := buf[:n]
		if len(pkt) < 4 || pkt[0] != magicByte0 || pkt[1] != magicByte1 || pkt[2] != protoVer {
			continue
		}
		switch pkt[3] {
		case msgHandshakeAck:
			continue
		case msgProbeReq:
			probeID, sentNano, ok := decodeProbePacket(r.cfg.PSK, pkt, msgProbeReq)
			if ok {
				resp := encodeProbePacket(r.cfg.PSK, msgProbeResp, probeID, sentNano)
				_, _ = conn.Write(resp)
			}
		case msgData:
			sessID, payload, ok := decodeReverseData(pkt)
			if !ok {
				continue
			}
			r.stats.rxBytes.Add(int64(len(payload)))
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
						frame := encodeReverseData(sid, resp)
						_, _ = conn.Write(frame)
					}
				}(sessID, lc)
			}
			_, _ = lconn.Write(payload)
		}
	}
}

func (r *udpReverseRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, error) {
	if count <= 0 {
		count = 5
	}
	r.peerMu.RLock()
	peer := r.peerAddr
	r.peerMu.RUnlock()
	if peer == nil || r.transportConn == nil {
		return 0, 100, errors.New("reverse peer not connected")
	}

	received := 0
	var totalMs float64
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		ch := make(chan int64, 1)
		r.probeMu.Lock()
		r.probeWaiters[probeID] = ch
		r.probeMu.Unlock()

		pkt := encodeProbePacket(r.cfg.PSK, msgProbeReq, probeID, sentNano)
		_, _ = r.transportConn.WriteToUDP(pkt, peer)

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
		return 0, 100, errors.New("reverse tunnel probe timed out")
	}
	avgMs := totalMs / float64(received)
	loss := float64(count-received) / float64(count) * 100.0
	return avgMs, loss, nil
}
