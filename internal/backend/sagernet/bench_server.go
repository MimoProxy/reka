// Test servers for benchmark peers. They pull in sing-box's inbounds,
// which the shipped core does not need; only builds tagged reka_bench
// compile them.

//go:build reka_bench

package sagernet

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// benchRoute relays directly and sends every domain ending in suffix to
// addr, so the benchmark peer needs no DNS.
func benchRoute(suffix string, addr netip.Addr) func(*Outbound) RouteFunc {
	return func(out *Outbound) RouteFunc {
		fixed := Fixed(out)
		return func(ctx context.Context, md Metadata) Route {
			r := fixed(ctx, md)
			if d := strings.ToLower(md.Destination.Domain); suffix != "" && strings.HasSuffix(d, suffix) {
				r.Destination = &Destination{Addr: addr, Port: md.Destination.Port}
			}
			return r
		}
	}
}

// StartBenchShadowsocksServer runs a Shadowsocks node for benchmarks.
func StartBenchShadowsocksServer(listen netip.AddrPort, method, password, suffix string, logger *slog.Logger) (*Server, error) {
	return startShadowsocksServer(listen, method, password, logger, benchRoute(suffix, listen.Addr()))
}

// StartVLESSTLSServer runs a VLESS node behind plain TLS for benchmarks.
func StartVLESSTLSServer(listen netip.AddrPort, uuid, serverName, certPath, keyPath, suffix string, logger *slog.Logger) (*Server, error) {
	return startNodeWithRoute(logger, benchRoute(suffix, listen.Addr()), func(b *Backend) (adapter.Inbound, string, error) {
		in, err := vless.NewInbound(b.ctx, b.router, b.componentLogger("inbound", "vless", "server"), "server", option.VLESSInboundOptions{
			ListenOptions: listenOpts(listen),
			Users:         []option.VLESSUser{{Name: "user", UUID: uuid}},
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
				Enabled: true, ServerName: serverName, CertificatePath: certPath, KeyPath: keyPath,
			}},
		})
		return in, "vless", err
	})
}

// StartBenchVMessServer runs a VMess (AEAD, alterId 0) node for benchmarks.
func StartBenchVMessServer(listen netip.AddrPort, uuid, suffix string, logger *slog.Logger) (*Server, error) {
	return startNodeWithRoute(logger, benchRoute(suffix, listen.Addr()), func(b *Backend) (adapter.Inbound, string, error) {
		in, err := vmess.NewInbound(b.ctx, b.router, b.componentLogger("inbound", "vmess", "server"), "server", option.VMessInboundOptions{
			ListenOptions: listenOpts(listen),
			Users:         []option.VMessUser{{Name: "user", UUID: uuid}},
		})
		return in, "vmess", err
	})
}

// StartBenchVMessTLSServer runs a VMess node behind plain TLS for
// benchmarks.
func StartBenchVMessTLSServer(listen netip.AddrPort, uuid, serverName, certPath, keyPath, suffix string, logger *slog.Logger) (*Server, error) {
	return startNodeWithRoute(logger, benchRoute(suffix, listen.Addr()), func(b *Backend) (adapter.Inbound, string, error) {
		in, err := vmess.NewInbound(b.ctx, b.router, b.componentLogger("inbound", "vmess", "server"), "server", option.VMessInboundOptions{
			ListenOptions: listenOpts(listen),
			Users:         []option.VMessUser{{Name: "user", UUID: uuid}},
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
				Enabled: true, ServerName: serverName, CertificatePath: certPath, KeyPath: keyPath,
			}},
		})
		return in, "vmess", err
	})
}

// StartBenchRealityServer runs a VLESS + REALITY node (optionally with a flow)
// whose handshake target is a local TLS server.
func StartBenchRealityServer(listen, target netip.AddrPort, uuid, flow, serverName, shortID string, privateKey []byte, suffix string, logger *slog.Logger) (*Server, error) {
	return startNodeWithRoute(logger, benchRoute(suffix, listen.Addr()), func(b *Backend) (adapter.Inbound, string, error) {
		in, err := vless.NewInbound(b.ctx, b.router, b.componentLogger("inbound", "vless", "server"), "server", option.VLESSInboundOptions{
			ListenOptions: listenOpts(listen),
			Users:         []option.VLESSUser{{Name: "user", UUID: uuid, Flow: flow}},
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
				Enabled: true, ServerName: serverName,
				Reality: &option.InboundRealityOptions{
					Enabled: true,
					Handshake: option.InboundRealityHandshakeOptions{
						ServerOptions: option.ServerOptions{Server: target.Addr().String(), ServerPort: target.Port()},
					},
					PrivateKey: base64.RawURLEncoding.EncodeToString(privateKey),
					ShortID:    badoption.Listable[string]{shortID},
				},
			}},
		})
		return in, "vless", err
	})
}

// StartBenchInbound runs a sing-box inbound of type typ whose options are
// the JSON object raw (listen address added), for protocol interop tests.
func StartBenchInbound(listen netip.AddrPort, typ, raw, suffix string, logger *slog.Logger) (*Server, error) {
	return startNodeWithRoute(logger, benchRoute(suffix, listen.Addr()), func(b *Backend) (adapter.Inbound, string, error) {
		l := b.componentLogger("inbound", typ, "server")
		lo := listenOpts(listen)
		data := []byte(raw)
		switch typ {
		case "snell":
			var o option.SnellInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := snell.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "trojan":
			var o option.TrojanInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := trojan.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "vless":
			var o option.VLESSInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := vless.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "vmess":
			var o option.VMessInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := vmess.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "shadowsocks":
			var o option.ShadowsocksInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := shadowsocks.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "hysteria2":
			var o option.Hysteria2InboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := hysteria2.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "tuic":
			var o option.TUICInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := tuic.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "socks":
			var o option.SocksInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := socks.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "http":
			var o option.HTTPMixedInboundOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenOptions = lo
			in, err := http.NewInbound(b.ctx, b.router, l, "server", o)
			return in, typ, err
		case "wireguard":
			// A WireGuard peer: what its clients send leaves through the
			// node's route.
			var o option.WireGuardEndpointOptions
			if err := json.Unmarshal(data, &o); err != nil {
				return nil, typ, err
			}
			o.ListenPort = listen.Port()
			ep, err := wireguard.NewEndpoint(b.ctx, b.router, b.componentLogger("endpoint", typ, "server"), "server", o)
			return ep, typ, err
		}
		return nil, typ, fmt.Errorf("bench inbound: unknown type %s", typ)
	})
}

// BenchTransportServer is a V2Ray transport server whose connections go
// to handle (a v2ray-plugin test server).
type BenchTransportServer struct {
	transport adapter.V2RayServerTransport
	listener  net.Listener
}

func (s *BenchTransportServer) Close() error {
	s.listener.Close()
	return s.transport.Close()
}

type benchTransportHandler func(net.Conn)

func (h benchTransportHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		h(conn)
		if onClose != nil {
			onClose(nil)
		}
	}()
}

// StartBenchTransportServer serves the V2Ray transport described by
// transportJSON (and TLS when tlsJSON is not empty) on listen.
func StartBenchTransportServer(listen netip.AddrPort, transportJSON, tlsJSON string, logger *slog.Logger, handle func(net.Conn)) (*BenchTransportServer, error) {
	var t option.V2RayTransportOptions
	if err := json.Unmarshal([]byte(transportJSON), &t); err != nil {
		return nil, err
	}
	ctx := context.Background()
	l := log.NewNOPFactory().Logger()
	var tlsConfig tls.ServerConfig
	if tlsJSON != "" {
		var o option.InboundTLSOptions
		if err := json.Unmarshal([]byte(tlsJSON), &o); err != nil {
			return nil, err
		}
		var err error
		if tlsConfig, err = tls.NewServer(ctx, l, o); err != nil {
			return nil, err
		}
		if err = tlsConfig.Start(); err != nil {
			return nil, err
		}
	}
	tr, err := v2ray.NewServerTransport(ctx, l, t, tlsConfig, benchTransportHandler(handle))
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", listen.String())
	if err != nil {
		return nil, err
	}
	go tr.Serve(ln)
	return &BenchTransportServer{transport: tr, listener: ln}, nil
}
