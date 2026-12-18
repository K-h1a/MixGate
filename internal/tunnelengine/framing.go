package tunnelengine

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

const (
	magicByte0 = 0x4D
	magicByte1 = 0x58
	protoVer   = 0x01

	msgHandshake    byte = 0x01
	msgHandshakeAck byte = 0x02
	msgData         byte = 0x03
	msgProbeReq     byte = 0x04
	msgProbeResp    byte = 0x05

	fakeTCPFlagSYN byte = 0x02
	fakeTCPFlagACK byte = 0x10
	fakeTCPFlagPSH byte = 0x08
	fakeTCPFlagPRB byte = 0x20

	maxPacketSize = 65535
)

var packetBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxPacketSize)
		return &b
	},
}

func getPacketBuf() *[]byte {
	return packetBufPool.Get().(*[]byte)
}

func putPacketBuf(b *[]byte) {
	packetBufPool.Put(b)
}

func computeHMAC(psk string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func verifyHMAC(psk string, expected []byte, parts ...[]byte) bool {
	actual := computeHMAC(psk, parts...)
	return hmac.Equal(actual, expected)
}

func encodeReverseHandshake(psk string, nonce []byte) []byte {
	hdr := []byte{magicByte0, magicByte1, protoVer, msgHandshake}
	sig := computeHMAC(psk, hdr, nonce)
	out := make([]byte, 0, len(hdr)+len(nonce)+len(sig))
	out = append(out, hdr...)
	out = append(out, nonce...)
	out = append(out, sig...)
	return out
}

func encodeReverseHandshakeAck(psk string, nonce []byte) []byte {
	hdr := []byte{magicByte0, magicByte1, protoVer, msgHandshakeAck}
	sig := computeHMAC(psk, hdr, nonce)
	out := make([]byte, 0, len(hdr)+len(nonce)+len(sig))
	out = append(out, hdr...)
	out = append(out, nonce...)
	out = append(out, sig...)
	return out
}

func verifyReverseControl(psk string, pkt []byte, expectType byte) ([]byte, bool) {
	if len(pkt) != 4+8+32 {
		return nil, false
	}
	if pkt[0] != magicByte0 || pkt[1] != magicByte1 || pkt[2] != protoVer || pkt[3] != expectType {
		return nil, false
	}
	nonce := pkt[4:12]
	sig := pkt[12:44]
	if !verifyHMAC(psk, sig, pkt[:4], nonce) {
		return nil, false
	}
	return nonce, true
}

func encodeReverseData(sessionID uint32, payload []byte) []byte {
	out := make([]byte, 10+len(payload))
	out[0] = magicByte0
	out[1] = magicByte1
	out[2] = protoVer
	out[3] = msgData
	binary.BigEndian.PutUint32(out[4:8], sessionID)
	binary.BigEndian.PutUint16(out[8:10], uint16(len(payload)))
	copy(out[10:], payload)
	return out
}

func decodeReverseData(pkt []byte) (uint32, []byte, bool) {
	if len(pkt) < 10 {
		return 0, nil, false
	}
	if pkt[0] != magicByte0 || pkt[1] != magicByte1 || pkt[2] != protoVer || pkt[3] != msgData {
		return 0, nil, false
	}
	sessionID := binary.BigEndian.Uint32(pkt[4:8])
	pLen := int(binary.BigEndian.Uint16(pkt[8:10]))
	if len(pkt) < 10+pLen {
		return 0, nil, false
	}
	return sessionID, pkt[10 : 10+pLen], true
}

func encodeProbePacket(psk string, msgType byte, probeID uint64, sentUnixNano int64) []byte {
	out := make([]byte, 4+16+32)
	out[0] = magicByte0
	out[1] = magicByte1
	out[2] = protoVer
	out[3] = msgType
	binary.BigEndian.PutUint64(out[4:12], probeID)
	binary.BigEndian.PutUint64(out[12:20], uint64(sentUnixNano))
	sig := computeHMAC(psk, out[:20])
	copy(out[20:52], sig)
	return out
}

func decodeProbePacket(psk string, pkt []byte, expectType byte) (uint64, int64, bool) {
	if len(pkt) != 52 {
		return 0, 0, false
	}
	if pkt[0] != magicByte0 || pkt[1] != magicByte1 || pkt[2] != protoVer || pkt[3] != expectType {
		return 0, 0, false
	}
	if !verifyHMAC(psk, pkt[20:52], pkt[:20]) {
		return 0, 0, false
	}
	probeID := binary.BigEndian.Uint64(pkt[4:12])
	sentNano := int64(binary.BigEndian.Uint64(pkt[12:20]))
	return probeID, sentNano, true
}

func writeStreamFrame(w io.Writer, msgType byte, sessionID uint32, payload []byte) error {
	if len(payload) > maxPacketSize {
		return errors.New("payload exceeds max frame size")
	}
	var hdr [7]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], sessionID)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(payload)))
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		return writeAll(w, payload)
	}
	return nil
}

func readStreamFrame(r io.Reader, buf []byte) (byte, uint32, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	msgType := hdr[0]
	sessionID := binary.BigEndian.Uint32(hdr[1:5])
	pLen := int(binary.BigEndian.Uint16(hdr[5:7]))
	if pLen > len(buf) {
		return 0, 0, nil, errors.New("frame exceeds buffer")
	}
	if pLen > 0 {
		if _, err := io.ReadFull(r, buf[:pLen]); err != nil {
			return 0, 0, nil, err
		}
	}
	return msgType, sessionID, buf[:pLen], nil
}

func writeFakeTCPFrame(w io.Writer, srcPort, dstPort uint16, seq, ack uint32, flags byte, sessionID uint32, payload []byte) error {
	if len(payload) > maxPacketSize {
		return errors.New("faketcp payload too large")
	}
	var hdr [20]byte
	binary.BigEndian.PutUint16(hdr[0:2], srcPort)
	binary.BigEndian.PutUint16(hdr[2:4], dstPort)
	binary.BigEndian.PutUint32(hdr[4:8], seq)
	binary.BigEndian.PutUint32(hdr[8:12], ack)
	hdr[12] = 0x50
	hdr[13] = flags
	binary.BigEndian.PutUint16(hdr[14:16], uint16(len(payload)))
	binary.BigEndian.PutUint32(hdr[16:20], sessionID)
	if err := writeAll(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		return writeAll(w, payload)
	}
	return nil
}

func readFakeTCPFrame(r io.Reader, buf []byte) (byte, uint32, uint32, []byte, error) {
	var hdr [20]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	seq := binary.BigEndian.Uint32(hdr[4:8])
	flags := hdr[13]
	pLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	sessionID := binary.BigEndian.Uint32(hdr[16:20])
	if pLen > len(buf) {
		return 0, 0, 0, nil, errors.New("faketcp frame exceeds buffer")
	}
	if pLen > 0 {
		if _, err := io.ReadFull(r, buf[:pLen]); err != nil {
			return 0, 0, 0, nil, err
		}
	}
	return flags, seq, sessionID, buf[:pLen], nil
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

func configureUDPSocketBuffers(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
}

func generateEphemeralTLSConfig() (*tls.Config, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "mixel-obfs-transport"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func clampPayloadMTU(payload []byte, mtu int) []byte {
	if mtu <= 0 || len(payload) <= mtu {
		return payload
	}
	return payload[:mtu]
}

func randomNonce8() []byte {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return b
}
