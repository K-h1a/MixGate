package tunnelengine

import (
	"context"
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

type fakeTCPConn struct {
	conn    net.Conn
	srcPort uint16
	dstPort uint16
	seq     atomic.Uint32
	ack     atomic.Uint32
	writeMu sync.Mutex
}

func (f *fakeTCPConn) send(flags byte, sessionID uint32, payload []byte) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	seq := f.seq.Add(uint32(len(payload)) + 1)
	ack := f.ack.Load()
	_ = f.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return writeFakeTCPFrame(f.conn, f.srcPort, f.dstPort, seq, ack, flags, sessionID, payload)
}

type fakeTCPRunner struct {
	cfg     agenthub.SyncTunnelItem
	stats   *tunnelRuntimeStats
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	closers []io.Closer

	activeMu   sync.RWMutex
	activeConn *fakeTCPConn

	sessMu   sync.RWMutex
	addrToID map[string]uint32
	idToAddr map[uint32]*net.UDPAddr
	nextID   atomic.Uint32
	cConn    *net.UDPConn

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
}

func startFakeTCP(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if cfg.TransportPort <= 0 {
		return nil, errors.New("faketcp requires transport_port")
	}
	ctx, cancel := context.WithCancel(parent)
	r := &fakeTCPRunner{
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

func (r *fakeTCPRunner) addCloser(c io.Closer) {
	r.mu.Lock()
	r.closers = append(r.closers, c)
	r.mu.Unlock()
}

func (r *fakeTCPRunner) Stop() {
	r.cancel()
	r.mu.Lock()
	for _, c := range r.closers {
		_ = c.Close()
	}
	r.closers = nil
	r.mu.Unlock()

	r.activeMu.Lock()
	if r.activeConn != nil && r.activeConn.conn != nil {
		_ = r.activeConn.conn.Close()
	}
	r.activeConn = nil
	r.activeMu.Unlock()

	r.wg.Wait()
}

func (r *fakeTCPRunner) startForeignServer() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", r.cfg.TransportPort))
	if err != nil {
		return fmt.Errorf("faketcp listen :%d: %w", r.cfg.TransportPort, err)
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
				r.handleForeignFakeTCP(c)
			}(conn)
		}
	}()
	return nil
}

func (r *fakeTCPRunner) handleForeignFakeTCP(conn net.Conn) {
	defer conn.Close()
	go func() {
		<-r.ctx.Done()
		_ = conn.Close()
	}()

	fc := &fakeTCPConn{
		conn:    conn,
		srcPort: uint16(r.cfg.TransportPort),
		dstPort: uint16(r.cfg.ListenPort),
	}

	bufPtr := getPacketBuf()
	defer putPacketBuf(bufPtr)
	buf := *bufPtr

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	flags, seq, _, payload, err := readFakeTCPFrame(conn, buf)
	if err != nil || flags != fakeTCPFlagSYN || len(payload) != 40 {
		return
	}
	nonce := payload[:8]
	if !verifyHMAC(r.cfg.PSK, payload[8:40], []byte{fakeTCPFlagSYN}, nonce) {
		return
	}
	fc.ack.Store(seq + 1)

	synAckPayload := append(append([]byte{}, nonce...), computeHMAC(r.cfg.PSK, []byte{fakeTCPFlagSYN | fakeTCPFlagACK}, nonce)...)
	if err := fc.send(fakeTCPFlagSYN|fakeTCPFlagACK, 0, synAckPayload); err != nil {
		return
	}

	flags, seq, _, _, err = readFakeTCPFrame(conn, buf)
	if err != nil || flags != fakeTCPFlagACK {
		return
	}
	fc.ack.Store(seq + 1)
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
		flags, seq, sessID, data, err := readFakeTCPFrame(conn, buf)
		if err != nil {
			return
		}
		fc.ack.Store(seq + 1)
		if flags&fakeTCPFlagPRB != 0 {
			_ = fc.send(fakeTCPFlagPRB|fakeTCPFlagACK, sessID, data)
			continue
		}
		if flags&fakeTCPFlagPSH == 0 {
			continue
		}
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
					if serr := fc.send(fakeTCPFlagPSH|fakeTCPFlagACK, sid, resp); serr != nil {
						return
					}
				}
			}(sessID, lc)
		}
		_, _ = lconn.Write(data)
	}
}

func (r *fakeTCPRunner) startIranClient() error {
	cAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	cConn, err := net.ListenUDP("udp", cAddr)
	if err != nil {
		return fmt.Errorf("faketcp client listen :%d: %w", r.cfg.ListenPort, err)
	}
	configureUDPSocketBuffers(cConn)
	r.cConn = cConn
	r.addCloser(cConn)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.maintainIranFakeTCP()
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
			r.activeMu.RLock()
			fc := r.activeConn
			r.activeMu.RUnlock()
			if fc == nil {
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
			payload := clampPayloadMTU(buf[:n], r.cfg.MTU)
			r.stats.rxBytes.Add(int64(len(payload)))
			_ = fc.send(fakeTCPFlagPSH|fakeTCPFlagACK, sid, payload)
		}
	}()

	return nil
}

func (r *fakeTCPRunner) maintainIranFakeTCP() {
	backoff := 300 * time.Millisecond
	target := net.JoinHostPort(r.cfg.PeerHost, fmt.Sprintf("%d", r.cfg.TransportPort))
	for {
		if r.ctx.Err() != nil {
			return
		}
		fc, err := r.dialFakeTCP(target)
		if err != nil {
			r.stats.setError("faketcp dial: " + err.Error())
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

		r.activeMu.Lock()
		r.activeConn = fc
		r.activeMu.Unlock()

		r.readIranFakeTCPLoop(fc)

		r.activeMu.Lock()
		if r.activeConn == fc {
			r.activeConn = nil
		}
		r.activeMu.Unlock()
		_ = fc.conn.Close()
	}
}

func (r *fakeTCPRunner) dialFakeTCP(target string) (*fakeTCPConn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: time.Duration(r.cfg.KeepaliveSec) * time.Second}
	conn, err := dialer.DialContext(r.ctx, "tcp", target)
	if err != nil {
		return nil, err
	}

	fc := &fakeTCPConn{
		conn:    conn,
		srcPort: uint16(r.cfg.ListenPort),
		dstPort: uint16(r.cfg.TransportPort),
	}

	nonce := randomNonce8()
	synPayload := append(append([]byte{}, nonce...), computeHMAC(r.cfg.PSK, []byte{fakeTCPFlagSYN}, nonce)...)
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := fc.send(fakeTCPFlagSYN, 0, synPayload); err != nil {
		_ = conn.Close()
		return nil, err
	}

	buf := make([]byte, 128)
	flags, seq, _, ackPayload, err := readFakeTCPFrame(conn, buf)
	if err != nil || flags != (fakeTCPFlagSYN|fakeTCPFlagACK) || len(ackPayload) != 40 {
		_ = conn.Close()
		return nil, errors.New("faketcp syn-ack failed")
	}
	if !verifyHMAC(r.cfg.PSK, ackPayload[8:40], []byte{fakeTCPFlagSYN | fakeTCPFlagACK}, nonce) {
		_ = conn.Close()
		return nil, errors.New("faketcp syn-ack hmac mismatch")
	}
	fc.ack.Store(seq + 1)

	if err := fc.send(fakeTCPFlagACK, 0, nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return fc, nil
}

func (r *fakeTCPRunner) readIranFakeTCPLoop(fc *fakeTCPConn) {
	bufPtr := getPacketBuf()
	defer putPacketBuf(bufPtr)
	buf := *bufPtr

	for {
		flags, seq, sessID, payload, err := readFakeTCPFrame(fc.conn, buf)
		if err != nil {
			return
		}
		fc.ack.Store(seq + 1)
		if flags&fakeTCPFlagPRB != 0 {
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
			continue
		}
		if flags&fakeTCPFlagPSH != 0 {
			r.sessMu.RLock()
			dst := r.idToAddr[sessID]
			r.sessMu.RUnlock()
			if dst != nil && r.cConn != nil {
				r.stats.txBytes.Add(int64(len(payload)))
				_, _ = r.cConn.WriteToUDP(payload, dst)
			}
		}
	}
}

func (r *fakeTCPRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, error) {
	if count <= 0 {
		count = 5
	}
	r.activeMu.RLock()
	fc := r.activeConn
	r.activeMu.RUnlock()
	if fc == nil {
		return 0, 100, errors.New("faketcp not connected")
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

		_ = fc.send(fakeTCPFlagPRB, 0, probePayload[:])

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
		return 0, 100, errors.New("faketcp probe timed out")
	}
	return totalMs / float64(received), float64(count-received) / float64(count) * 100.0, nil
}
