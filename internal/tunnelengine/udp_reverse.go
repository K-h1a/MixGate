package tunnelengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

const (
	udpRegReq       byte = 0x21
	udpRegAck       byte = 0x22
	udpDataToKharej byte = 0x23
	udpDataToIran   byte = 0x24
	udpProbeReq     byte = 0x25
	udpProbeResp    byte = 0x26
	udpLinkReq      byte = 0x27
	udpLinkResp     byte = 0x28
)

type rawUDPReverseRunner struct {
	cfg     agenthub.SyncTunnelItem
	preset  PresetParams
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closers []io.Closer

	carrierConn *net.UDPConn
	listenConn  *net.UDPConn

	peerMu        sync.RWMutex
	peerAddr      *net.UDPAddr
	peerLastSeen  time.Time

	sessMu     sync.RWMutex
	idToClient map[uint32]*rawUDPClientEntry
	addrToID   map[string]uint32
	nextSessID atomic.Uint32

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
	linkWaiters  map[uint64]chan rawUDPLinkReply
}

type rawUDPClientEntry struct {
	addr       *net.UDPAddr
	lastActive atomic.Int64
}

type rawUDPLinkReply struct {
	sentNano   int64
	targetOpen bool
	errMsg     string
}

type rawUDPForeignSess struct {
	conn       *net.UDPConn
	lastActive atomic.Int64
}

func startRawUDPReverseTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("udp reverse tunnel requires transport_port")
	}
	preset := ResolvePreset(cfg)
	ctx, cancel := context.WithCancel(parent)
	r := &rawUDPReverseRunner{
		cfg:          cfg,
		preset:       preset,
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		idToClient:   make(map[uint32]*rawUDPClientEntry),
		addrToID:     make(map[string]uint32),
		probeWaiters: make(map[uint64]chan int64),
		linkWaiters:  make(map[uint64]chan rawUDPLinkReply),
	}

	if cfg.Role == "iran" {
		if err := r.startIran(); err != nil {
			r.Stop()
			return nil, err
		}
		return r, nil
	}
	if err := r.startForeign(); err != nil {
		r.Stop()
		return nil, err
	}
	return r, nil
}

func (r *rawUDPReverseRunner) addCloser(c io.Closer) {
	r.closeMu.Lock()
	r.closers = append(r.closers, c)
	r.closeMu.Unlock()
}

func (r *rawUDPReverseRunner) Stop() {
	r.cancel()
	r.closeMu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.closeMu.Unlock()
	r.stats.activeConns.Store(0)
	r.wg.Wait()
}

func (r *rawUDPReverseRunner) isTrafficLimitReached() bool {
	if r.cfg.TrafficLimitBytes <= 0 {
		return false
	}
	return r.stats.rxBytes.Load()+r.stats.txBytes.Load() >= r.cfg.TrafficLimitBytes
}

func (r *rawUDPReverseRunner) getPeerAddr() *net.UDPAddr {
	r.peerMu.RLock()
	defer r.peerMu.RUnlock()
	if r.peerAddr == nil || time.Since(r.peerLastSeen) > 30*time.Second {
		return nil
	}
	return r.peerAddr
}

func (r *rawUDPReverseRunner) startIran() error {
	cAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort))
	if err != nil {
		return err
	}
	carrier, err := net.ListenUDP("udp", cAddr)
	if err != nil {
		return fmt.Errorf("udp carrier listen :%d: %w", r.cfg.TransportPort, err)
	}
	tuneUDPSocket(carrier, r.preset.SockBufBytes)
	r.carrierConn = carrier
	r.addCloser(carrier)

	lAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	listen, err := net.ListenUDP("udp", lAddr)
	if err != nil {
		return fmt.Errorf("udp forward listen :%d: %w", r.cfg.ListenPort, err)
	}
	tuneUDPSocket(listen, r.preset.SockBufBytes)
	r.listenConn = listen
	r.addCloser(listen)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, maxDatagramSize)
		for {
			n, from, rErr := carrier.ReadFromUDP(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 4 || buf[0] != authMagic0 || buf[1] != authMagic1 || buf[2] != authVer {
				continue
			}
			switch buf[3] {
			case udpRegReq:
				if n == 52 && verifyHMAC(r.cfg.PSK, buf[20:52], buf[:20]) {
					r.peerMu.Lock()
					r.peerAddr = from
					r.peerLastSeen = time.Now()
					r.peerMu.Unlock()
					r.stats.activeConns.Store(1)
					var ack [36]byte
					ack[0] = authMagic0
					ack[1] = authMagic1
					ack[2] = authVer
					ack[3] = udpRegAck
					copy(ack[4:36], computeHMAC(r.cfg.PSK, []byte("udp-ack"), buf[4:20]))
					_, _ = carrier.WriteToUDP(ack[:], from)
				} else {
					r.stats.setError("authentication token mismatch")
				}
			case udpDataToIran:
				if n < 8 {
					continue
				}
				sid := binary.BigEndian.Uint32(buf[4:8])
				r.sessMu.RLock()
				entry := r.idToClient[sid]
				r.sessMu.RUnlock()
				if entry != nil {
					entry.lastActive.Store(time.Now().UnixNano())
					payload := buf[8:n]
					r.stats.txBytes.Add(int64(len(payload)))
					_, _ = listen.WriteToUDP(payload, entry.addr)
				}
			case udpProbeResp:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpProbeResp); ok {
					r.probeMu.Lock()
					ch := r.probeWaiters[probeID]
					r.probeMu.Unlock()
					if ch != nil {
						select {
						case ch <- sentNano:
						default:
						}
					}
				}
			case udpLinkResp:
				if n >= 23 {
					probeID := binary.BigEndian.Uint64(buf[4:12])
					sentNano := int64(binary.BigEndian.Uint64(buf[12:20]))
					open := buf[20] == 1
					eLen := int(binary.BigEndian.Uint16(buf[21:23]))
					errMsg := ""
					if eLen > 0 && 23+eLen <= n {
						errMsg = string(buf[23 : 23+eLen])
					}
					r.probeMu.Lock()
					ch := r.linkWaiters[probeID]
					r.probeMu.Unlock()
					if ch != nil {
						select {
						case ch <- rawUDPLinkReply{sentNano: sentNano, targetOpen: open, errMsg: errMsg}:
						default:
						}
					}
				}
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, maxDatagramSize)
		frame := make([]byte, maxDatagramSize+8)
		for {
			n, clientAddr, rErr := listen.ReadFromUDP(buf)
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
			peer := r.getPeerAddr()
			if peer == nil {
				r.stats.activeConns.Store(0)
				r.stats.setError(fmt.Sprintf("listening on UDP :%d, waiting for kharej UDP registration on :%d", r.cfg.ListenPort, r.cfg.TransportPort))
				continue
			}
			key := clientAddr.String()
			r.sessMu.RLock()
			sid, ok := r.addrToID[key]
			entry := r.idToClient[sid]
			r.sessMu.RUnlock()
			if !ok || entry == nil {
				sid = r.nextSessID.Add(1)
				entry = &rawUDPClientEntry{addr: clientAddr}
				r.sessMu.Lock()
				r.addrToID[key] = sid
				r.idToClient[sid] = entry
				r.sessMu.Unlock()
			}
			entry.lastActive.Store(time.Now().UnixNano())
			frame[0] = authMagic0
			frame[1] = authMagic1
			frame[2] = authVer
			frame[3] = udpDataToKharej
			binary.BigEndian.PutUint32(frame[4:8], sid)
			copy(frame[8:8+n], buf[:n])
			r.stats.rxBytes.Add(int64(n))
			_, _ = carrier.WriteToUDP(frame[:8+n], peer)
		}
	}()

	return nil
}

func (r *rawUDPReverseRunner) startForeign() error {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		r.stats.setError(err.Error())
		return err
	}
	target := net.JoinHostPort(peerHost, fmt.Sprintf("%d", r.cfg.TransportPort))
	rAddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, rAddr)
	if err != nil {
		return err
	}
	tuneUDPSocket(conn, r.preset.SockBufBytes)
	r.carrierConn = conn
	r.addCloser(conn)

	localTarget := net.JoinHostPort(resolveTargetHost(r.cfg), fmt.Sprintf("%d", r.cfg.TargetPort))
	localUDPAddr, err := net.ResolveUDPAddr("udp", localTarget)
	if err != nil {
		return err
	}

	var fMu sync.RWMutex
	foreignSessions := make(map[uint32]*rawUDPForeignSess)

	sendReg := func() {
		pkt := encodeDirectProbe(r.cfg.PSK, udpRegReq, uint64(time.Now().UnixNano()), time.Now().UnixNano())
		_, _ = conn.Write(pkt)
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		sendReg()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				fMu.Lock()
				for k, s := range foreignSessions {
					_ = s.conn.Close()
					delete(foreignSessions, k)
				}
				fMu.Unlock()
				return
			case <-ticker.C:
				sendReg()
				cutoff := time.Now().Add(-2 * time.Minute).UnixNano()
				fMu.Lock()
				for k, s := range foreignSessions {
					if s.lastActive.Load() < cutoff {
						_ = s.conn.Close()
						delete(foreignSessions, k)
					}
				}
				fMu.Unlock()
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, maxDatagramSize+16)
		for {
			n, rErr := conn.Read(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				r.stats.setError(FormatDialError("udp", target, rErr))
				continue
			}
			if n < 4 || buf[0] != authMagic0 || buf[1] != authMagic1 || buf[2] != authVer {
				continue
			}
			switch buf[3] {
			case udpRegAck:
				r.stats.setError("")
				r.stats.activeConns.Store(1)
			case udpDataToKharej:
				if n < 8 {
					continue
				}
				sid := binary.BigEndian.Uint32(buf[4:8])
				payload := buf[8:n]
				fMu.RLock()
				sess, ok := foreignSessions[sid]
				fMu.RUnlock()
				if !ok {
					lc, dErr := net.DialUDP("udp", nil, localUDPAddr)
					if dErr != nil {
						r.stats.setError("dial local udp " + localTarget + ": " + dErr.Error())
						continue
					}
					tuneUDPSocket(lc, r.preset.SockBufBytes)
					sess = &rawUDPForeignSess{conn: lc}
					sess.lastActive.Store(time.Now().UnixNano())
					fMu.Lock()
					foreignSessions[sid] = sess
					fMu.Unlock()

					r.wg.Add(1)
					go func(sessionID uint32, fs *rawUDPForeignSess) {
						defer r.wg.Done()
						rb := make([]byte, maxDatagramSize)
						out := make([]byte, maxDatagramSize+8)
						for {
							_ = fs.conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
							rn, err := fs.conn.Read(rb)
							if err != nil {
								return
							}
							fs.lastActive.Store(time.Now().UnixNano())
							out[0] = authMagic0
							out[1] = authMagic1
							out[2] = authVer
							out[3] = udpDataToIran
							binary.BigEndian.PutUint32(out[4:8], sessionID)
							copy(out[8:8+rn], rb[:rn])
							r.stats.txBytes.Add(int64(rn))
							_, _ = conn.Write(out[:8+rn])
						}
					}(sid, sess)
				}
				sess.lastActive.Store(time.Now().UnixNano())
				r.stats.rxBytes.Add(int64(len(payload)))
				_, _ = sess.conn.Write(payload)
			case udpProbeReq:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpProbeReq); ok {
					resp := encodeDirectProbe(r.cfg.PSK, udpProbeResp, probeID, sentNano)
					_, _ = conn.Write(resp)
				}
			case udpLinkReq:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, buf[:n], udpLinkReq); ok {
					open, errMsg := checkLocalTargetPort(localTarget, false, true, false, 2)
					eb := []byte(errMsg)
					if len(eb) > 512 {
						eb = eb[:512]
					}
					resp := make([]byte, 23+len(eb))
					resp[0] = authMagic0
					resp[1] = authMagic1
					resp[2] = authVer
					resp[3] = udpLinkResp
					binary.BigEndian.PutUint64(resp[4:12], probeID)
					binary.BigEndian.PutUint64(resp[12:20], uint64(sentNano))
					if open {
						resp[20] = 1
					}
					binary.BigEndian.PutUint16(resp[21:23], uint16(len(eb)))
					copy(resp[23:], eb)
					_, _ = conn.Write(resp)
				}
			}
		}
	}()

	return nil
}

func (r *rawUDPReverseRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	if count <= 0 {
		count = 4
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	peer := r.getPeerAddr()
	if peer == nil {
		return 0, 0, 100, fmt.Errorf("listening on UDP :%d, waiting for kharej UDP registration on :%d", r.cfg.ListenPort, r.cfg.TransportPort)
	}
	samples := make([]float64, 0, count)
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

		pkt := encodeDirectProbe(r.cfg.PSK, udpProbeReq, probeID, sentNano)
		_, _ = r.carrierConn.WriteToUDP(pkt, peer)

		timer := time.NewTimer(timeout)
		select {
		case rSent := <-ch:
			samples = append(samples, float64(time.Now().UnixNano()-rSent)/1e6)
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		r.probeMu.Lock()
		delete(r.probeWaiters, probeID)
		r.probeMu.Unlock()
	}
	if len(samples) == 0 {
		return 0, 0, 100, errors.New("udp reverse probe timed out")
	}
	avg, jitter := computeRTTAndJitter(samples)
	loss := float64(count-len(samples)) / float64(count) * 100.0
	return avg, jitter, loss, nil
}

func (r *rawUDPReverseRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	peer := r.getPeerAddr()
	if peer == nil {
		return LinkTestResult{
			Reachable:  false,
			PacketLoss: 100,
			Error:      fmt.Sprintf("listening on UDP :%d, waiting for kharej UDP registration on :%d", r.cfg.ListenPort, r.cfg.TransportPort),
		}
	}
	probeID := uint64(time.Now().UnixNano())
	sentNano := time.Now().UnixNano()
	ch := make(chan rawUDPLinkReply, 1)
	r.probeMu.Lock()
	r.linkWaiters[probeID] = ch
	r.probeMu.Unlock()
	defer func() {
		r.probeMu.Lock()
		delete(r.linkWaiters, probeID)
		r.probeMu.Unlock()
	}()

	pkt := encodeDirectProbe(r.cfg.PSK, udpLinkReq, probeID, sentNano)
	_, _ = r.carrierConn.WriteToUDP(pkt, peer)

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case rep := <-ch:
		rttMs := float64(time.Now().UnixNano()-rep.sentNano) / 1e6
		return LinkTestResult{
			Reachable:      true,
			TargetPortOpen: rep.targetOpen,
			LatencyMs:      math.Round(rttMs*100) / 100,
			PacketLoss:     0,
			Error:          rep.errMsg,
			Detail:         fmt.Sprintf("Raw UDP carrier active (RTT %.1f ms); Kharej target :%d open=%v", rttMs, r.cfg.TargetPort, rep.targetOpen),
		}
	case <-timer.C:
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: "udp link test timed out"}
	case <-ctx.Done():
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: ctx.Err().Error()}
	}
}
