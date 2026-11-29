//go:build with_gvisor

package packettunnel

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

// maxReflectedRoutes bounds the per-packet lookup.
const maxReflectedRoutes = 16

// reflectableSpace is where reflected routes may lie. Reflecting public or
// multicast space would send ordinary traffic back to the device.
var reflectableSpace = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func reflectable(prefix netip.Prefix) bool {
	for _, space := range reflectableSpace {
		if prefix.Bits() >= space.Bits() && space.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// parseReflectedRoutes accepts addresses and CIDR prefixes. It returns the
// valid prefixes and the entries it could not use.
func parseReflectedRoutes(items []string) (routes []netip.Prefix, invalid []string) {
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			addr, addrErr := netip.ParseAddr(item)
			if addrErr != nil || addr.Zone() != "" {
				invalid = append(invalid, item)
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		addr := prefix.Addr().Unmap()
		prefix = netip.PrefixFrom(addr, prefix.Bits()-(prefix.Addr().BitLen()-addr.BitLen())).Masked()
		if !reflectable(prefix) || len(routes) == maxReflectedRoutes {
			invalid = append(invalid, item)
			continue
		}
		routes = append(routes, prefix)
	}
	return routes, invalid
}

// setReflectedRoutes replaces the reflected destinations for later packets.
func (s *Session) setReflectedRoutes(items []string) {
	routes, invalid := parseReflectedRoutes(items)
	if len(invalid) != 0 {
		s.logger.Warn("Ignoring reflected routes", "routes", invalid)
	}
	if len(routes) == 0 {
		if s.reflected.Swap(nil) != nil {
			s.logger.Info("Reflected routes cleared")
		}
		return
	}
	if current := s.reflected.Load(); current != nil && slices.Equal(*current, routes) {
		return
	}
	s.reflected.Store(&routes)
	s.logger.Info("Reflected routes set", "count", len(routes))
}

// reflectPacket sends a host packet addressed to a reflected route back to
// the host with its addresses swapped. Swapping keeps the IPv4 header
// checksum and the transport pseudo-header checksum valid.
func (s *Session) reflectPacket(protocol tcpip.NetworkProtocolNumber, data []byte) bool {
	routes := s.reflected.Load()
	if routes == nil {
		return false
	}
	var source, destination []byte
	if protocol == header.IPv4ProtocolNumber {
		source, destination = data[12:16], data[16:20]
	} else {
		source, destination = data[8:24], data[24:40]
	}
	target, _ := netip.AddrFromSlice(destination)
	matched := false
	for _, route := range *routes {
		if route.Contains(target) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	packet := make([]byte, len(data))
	copy(packet, data)
	if protocol == header.IPv4ProtocolNumber {
		copy(packet[12:16], destination)
		copy(packet[16:20], source)
	} else {
		copy(packet[8:24], destination)
		copy(packet[24:40], source)
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	defer pkt.DecRef()
	var list stack.PacketBufferList
	list.PushBack(pkt)
	if n, _ := s.device.endpoint.WritePackets(list); n == 1 {
		s.device.written.Add(1)
	} else {
		s.device.dropped.Add(1)
	}
	return true
}
