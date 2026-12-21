package tunnelengine

import (
	"io"
	"net"

	proxyproto "github.com/pires/go-proxyproto"
)

func NormalizeProxyProtoVersion(v int) byte {
	if v == 1 {
		return 1
	}
	return 2
}

func WriteProxyProtoHeader(w io.Writer, srcAddr, dstAddr net.Addr, version int) error {
	hdr := proxyproto.HeaderProxyFromAddrs(NormalizeProxyProtoVersion(version), srcAddr, dstAddr)
	_, err := hdr.WriteTo(w)
	return err
}
