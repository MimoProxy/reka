//go:build with_gvisor

package packettunnel

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/checksum"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
)

func TestParseReflectedRoutes(t *testing.T) {
	routes, invalid := parseReflectedRoutes([]string{
		"10.7.0.1", " 10.7.0.0/24 ", "::ffff:10.7.0.2", "fd00::1", "",
		"8.8.8.8", "10.0.0.0/7", "224.0.0.1", "not-an-address", "fe80::1%en0",
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("10.7.0.1/32"), netip.MustParsePrefix("10.7.0.0/24"),
		netip.MustParsePrefix("10.7.0.2/32"), netip.MustParsePrefix("fd00::1/128"),
	}
	if !slices.Equal(routes, want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}
	if want := []string{"8.8.8.8", "10.0.0.0/7", "224.0.0.1", "not-an-address", "fe80::1%en0"}; !slices.Equal(invalid, want) {
		t.Fatalf("invalid = %v, want %v", invalid, want)
	}
	many := make([]string, maxReflectedRoutes+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 7, 0, byte(i)}).String()
	}
	if routes, invalid := parseReflectedRoutes(many); len(routes) != maxReflectedRoutes || len(invalid) != 1 {
		t.Fatalf("got %d routes and %d invalid, want %d and 1", len(routes), len(invalid), maxReflectedRoutes)
	}
}

func udpPacket(t *testing.T, source, destination netip.AddrPort, payload []byte) []byte {
	t.Helper()
	src, dst := tcpip.AddrFromSlice(source.Addr().AsSlice()), tcpip.AddrFromSlice(destination.Addr().AsSlice())
	ipSize := header.IPv4MinimumSize
	if source.Addr().Is6() {
		ipSize = header.IPv6MinimumSize
	}
	length := header.UDPMinimumSize + len(payload)
	packet := make([]byte, ipSize+length)
	if source.Addr().Is4() {
		ip := header.IPv4(packet)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: src, DstAddr: dst,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(packet).Encode(&header.IPv6Fields{
			PayloadLength: uint16(length), TransportProtocol: header.UDPProtocolNumber, HopLimit: 64, SrcAddr: src, DstAddr: dst,
		})
	}
	udp := header.UDP(packet[ipSize:])
	udp.Encode(&header.UDPFields{SrcPort: source.Port(), DstPort: destination.Port(), Length: uint16(length)})
	copy(udp.Payload(), payload)
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(length))
	udp.SetChecksum(^checksum.Checksum(udp, sum))
	return packet
}

func checkUDPPacket(t *testing.T, packet []byte, source, destination netip.AddrPort) {
	t.Helper()
	ipSize := header.IPv4MinimumSize
	var src, dst []byte
	if packet[0]>>4 == 4 {
		if !header.IPv4(packet).IsChecksumValid() {
			t.Fatal("IPv4 header checksum is invalid")
		}
		src, dst = packet[12:16], packet[16:20]
	} else {
		ipSize = header.IPv6MinimumSize
		src, dst = packet[8:24], packet[24:40]
	}
	gotSource, _ := netip.AddrFromSlice(src)
	gotDestination, _ := netip.AddrFromSlice(dst)
	udp := header.UDP(packet[ipSize:])
	if got := netip.AddrPortFrom(gotSource, udp.SourcePort()); got != source {
		t.Fatalf("source = %v, want %v", got, source)
	}
	if got := netip.AddrPortFrom(gotDestination, udp.DestinationPort()); got != destination {
		t.Fatalf("destination = %v, want %v", got, destination)
	}
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber,
		tcpip.AddrFromSlice(src), tcpip.AddrFromSlice(dst), uint16(len(udp)))
	if checksum.Checksum(udp, sum) != 0xffff {
		t.Fatal("UDP checksum is invalid")
	}
}

func TestSubmitReflectsConfiguredRoutes(t *testing.T) {
	s := newSession()
	defer s.cancel()
	s.setReflectedRoutes([]string{"10.7.0.1", "fd00::1"})
	for _, tc := range []struct{ device, reflected netip.AddrPort }{
		{netip.MustParseAddrPort("172.27.255.1:50000"), netip.MustParseAddrPort("10.7.0.1:62078")},
		{netip.MustParseAddrPort("[fd83:7265:6b61::1]:50000"), netip.MustParseAddrPort("[fd00::1]:62078")},
	} {
		if !s.Submit(udpPacket(t, tc.device, tc.reflected, []byte("lockdown"))) {
			t.Fatalf("Submit to %v was rejected", tc.reflected)
		}
		lengths := make([]uint16, 1)
		output := make([]byte, s.MTU())
		if n := s.ReadBatch(output, lengths); n != 1 {
			t.Fatalf("ReadBatch = %d, want 1", n)
		}
		packet := output[:lengths[0]]
		// Only addresses swap: lockdownd sees a peer at the reflected address
		// and its reply, reflected again, returns to the client's socket.
		checkUDPPacket(t, packet,
			netip.AddrPortFrom(tc.reflected.Addr(), tc.device.Port()),
			netip.AddrPortFrom(tc.device.Addr(), tc.reflected.Port()))
		if string(packet[len(packet)-8:]) != "lockdown" {
			t.Fatalf("payload = %q", packet[len(packet)-8:])
		}
	}
	// Other destinations go to the stack, not back to the host.
	s.Submit(udpPacket(t, netip.MustParseAddrPort("172.27.255.1:50000"), netip.MustParseAddrPort("10.7.0.2:62078"), nil))
	if packet := s.device.endpoint.Read(); packet != nil {
		packet.DecRef()
		t.Fatal("unreflected packet came back to the host")
	}
	s.setReflectedRoutes(nil)
	if s.reflected.Load() != nil {
		t.Fatal("reflected routes were not cleared")
	}
	s.Submit(udpPacket(t, netip.MustParseAddrPort("172.27.255.1:50000"), netip.MustParseAddrPort("10.7.0.1:62078"), nil))
	if packet := s.device.endpoint.Read(); packet != nil {
		packet.DecRef()
		t.Fatal("packet was reflected after routes were cleared")
	}
}
