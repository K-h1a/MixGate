//go:build linux

package tunnelengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mixgate/internal/agenthub"
)

const (
	icmpTypeEchoReply   byte = 0
	icmpTypeEchoRequest byte = 8
	icmpFrameReg        byte = 0x31
	icmpFrameData       byte = 0x32
	icmpFrameProbe      byte = 0x33
)

type icmpRunner struct {
	cfg    agenthub.SyncTunnelItem
	preset PresetParams
	stats  *tunnelRuntimeStats
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	rawConn    net.PacketConn
	listenConn *net.UDPConn
	icmpID     uint16
	seq        atomic.Uint32

	peerMu       sync.RWMutex
	peerIP       net.Addr
	peerLastSeen time.Time

	probeMu      sync.Mutex
	probeWaiters map[uint64]chan int64
}

func startICMPTunnel(parent context.Context, cfg agenthub.SyncTunnelItem, stats *tunnelRuntimeStats) (tunnelRunner, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("icmp tunnel requires Linux root or CAP_NET_RAW privileges")
	}
	rawConn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("icmp raw socket requires CAP_NET_RAW/root: %w", err)
	}
	ctx, cancel := context.WithCancel(parent)
	r := &icmpRunner{
		cfg:          cfg,
		preset:       ResolvePreset(cfg),
		stats:        stats,
		ctx:          ctx,
		cancel:       cancel,
		rawConn:      rawConn,
		icmpID:       uint16((cfg.TunnelID & 0x7FFF) | 0x4D00),
		probeWaiters: make(map[uint64]chan int64),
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

func (r *icmpRunner) Stop() {
	r.cancel()
	if r.rawConn != nil {
		_ = r.rawConn.Close()
	}
	if r.listenConn != nil {
		_ = r.listenConn.Close()
	}
	r.stats.activeConns.Store(0)
	r.wg.Wait()
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildICMPPacket(msgType byte, id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = msgType
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], payload)
	cs := icmpChecksum(pkt)
	binary.BigEndian.PutUint16(pkt[2:4], cs)
	return pkt
}

func (r *icmpRunner) startIran() error {
	uAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("0.0.0.0:%d", r.cfg.ListenPort))
	if err != nil {
		return err
	}
	uConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return fmt.Errorf("icmp udp listen :%d: %w", r.cfg.ListenPort, err)
	}
	r.listenConn = uConn

	var lastClientMu sync.RWMutex
	var lastClient *net.UDPAddr

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 2048)
		for {
			n, from, rErr := r.rawConn.ReadFrom(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 12 {
				continue
			}
			id := binary.BigEndian.Uint16(buf[4:6])
			if id != r.icmpID {
				continue
			}
			payload := buf[8:n]
			if len(payload) < 4 || payload[0] != authMagic0 || payload[1] != authMagic1 || payload[2] != authVer {
				continue
			}
			switch payload[3] {
			case icmpFrameReg:
				if len(payload) == 52 && verifyHMAC(r.cfg.PSK, payload[20:52], payload[:20]) {
					r.peerMu.Lock()
					r.peerIP = from
					r.peerLastSeen = time.Now()
					r.peerMu.Unlock()
					r.stats.activeConns.Store(1)
				}
			case icmpFrameProbe:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, payload, icmpFrameProbe); ok {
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
			case icmpFrameData:
				data := payload[4:]
				lastClientMu.RLock()
				cli := lastClient
				lastClientMu.RUnlock()
				if cli != nil && len(data) > 0 {
					r.stats.txBytes.Add(int64(len(data)))
					_, _ = uConn.WriteToUDP(data, cli)
				}
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 1500)
		for {
			n, clientAddr, rErr := uConn.ReadFromUDP(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			lastClientMu.Lock()
			lastClient = clientAddr
			lastClientMu.Unlock()
			r.peerMu.RLock()
			peer := r.peerIP
			r.peerMu.RUnlock()
			if peer == nil {
				continue
			}
			frame := make([]byte, 4+n)
			frame[0] = authMagic0
			frame[1] = authMagic1
			frame[2] = authVer
			frame[3] = icmpFrameData
			copy(frame[4:], buf[:n])
			r.stats.rxBytes.Add(int64(n))
			pkt := buildICMPPacket(icmpTypeEchoReply, r.icmpID, uint16(r.seq.Add(1)), frame)
			_, _ = r.rawConn.WriteTo(pkt, peer)
		}
	}()
	return nil
}

func (r *icmpRunner) startForeign() error {
	peerHost, err := resolvePeerHost(r.cfg.PeerHost)
	if err != nil {
		return err
	}
	ipAddr, err := net.ResolveIPAddr("ip4", peerHost)
	if err != nil {
		return err
	}
	localTarget := net.JoinHostPort(resolveTargetHost(r.cfg), fmt.Sprintf("%d", r.cfg.TargetPort))
	localUDPAddr, err := net.ResolveUDPAddr("udp", localTarget)
	if err != nil {
		return err
	}
	localConn, err := net.DialUDP("udp", nil, localUDPAddr)
	if err != nil {
		return err
	}
	r.listenConn = localConn

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		sendReg := func() {
			reg := encodeDirectProbe(r.cfg.PSK, icmpFrameReg, uint64(time.Now().UnixNano()), time.Now().UnixNano())
			pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), reg)
			_, _ = r.rawConn.WriteTo(pkt, ipAddr)
		}
		sendReg()
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				sendReg()
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 2048)
		for {
			n, _, rErr := r.rawConn.ReadFrom(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			if n < 12 || binary.BigEndian.Uint16(buf[4:6]) != r.icmpID {
				continue
			}
			payload := buf[8:n]
			if len(payload) < 4 || payload[0] != authMagic0 || payload[1] != authMagic1 || payload[2] != authVer {
				continue
			}
			switch payload[3] {
			case icmpFrameProbe:
				if probeID, sentNano, ok := decodeDirectProbe(r.cfg.PSK, payload, icmpFrameProbe); ok {
					resp := encodeDirectProbe(r.cfg.PSK, icmpFrameProbe, probeID, sentNano)
					pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), resp)
					_, _ = r.rawConn.WriteTo(pkt, ipAddr)
				}
			case icmpFrameData:
				data := payload[4:]
				r.stats.rxBytes.Add(int64(len(data)))
				_, _ = localConn.Write(data)
			}
		}
	}()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 1500)
		for {
			n, rErr := localConn.Read(buf)
			if rErr != nil {
				if r.ctx.Err() != nil {
					return
				}
				continue
			}
			frame := make([]byte, 4+n)
			frame[0] = authMagic0
			frame[1] = authMagic1
			frame[2] = authVer
			frame[3] = icmpFrameData
			copy(frame[4:], buf[:n])
			r.stats.txBytes.Add(int64(n))
			pkt := buildICMPPacket(icmpTypeEchoRequest, r.icmpID, uint16(r.seq.Add(1)), frame)
			_, _ = r.rawConn.WriteTo(pkt, ipAddr)
		}
	}()
	return nil
}

func (r *icmpRunner) Probe(ctx context.Context, count int, timeout time.Duration) (float64, float64, float64, error) {
	r.peerMu.RLock()
	peer := r.peerIP
	r.peerMu.RUnlock()
	if peer == nil {
		return 0, 0, 100, errors.New("waiting for kharej ICMP peer registration")
	}
	if count <= 0 {
		count = 3
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	samples := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		probeID := uint64(time.Now().UnixNano()) + uint64(i)
		sentNano := time.Now().UnixNano()
		ch := make(chan int64, 1)
		r.probeMu.Lock()
		r.probeWaiters[probeID] = ch
		r.probeMu.Unlock()

		frame := encodeDirectProbe(r.cfg.PSK, icmpFrameProbe, probeID, sentNano)
		pkt := buildICMPPacket(icmpTypeEchoReply, r.icmpID, uint16(r.seq.Add(1)), frame)
		_, _ = r.rawConn.WriteTo(pkt, peer)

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
		return 0, 0, 100, errors.New("icmp probe timed out")
	}
	avg, jitter := computeRTTAndJitter(samples)
	return avg, jitter, float64(count-len(samples)) / float64(count) * 100.0, nil
}

func (r *icmpRunner) TestLink(ctx context.Context, timeout time.Duration) LinkTestResult {
	avg, jitter, loss, err := r.Probe(ctx, 3, timeout)
	if err != nil {
		return LinkTestResult{Reachable: false, PacketLoss: 100, Error: err.Error()}
	}
	return LinkTestResult{
		Reachable:      true,
		TargetPortOpen: true,
		LatencyMs:      math.Round(avg*100) / 100,
		JitterMs:       math.Round(jitter*100) / 100,
		PacketLoss:     math.Round(loss*100) / 100,
		Detail:         fmt.Sprintf("ICMP tunnel active (RTT %.1f ms)", avg),
	}
}
