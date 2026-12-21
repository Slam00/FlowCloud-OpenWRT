// Package netx holds the socket helpers the daemon needs on OpenWrt.
package netx

import (
	"context"
	"net"
	"net/http"
	"syscall"
	"time"
)

// Marks the daemon owns: four bits of the packet mark. 0x01-0x0c select a
// tunnel, MarkDirect keeps a packet on the main routing table and out of
// every section (it has no ip rule of its own).
const (
	MarkMask   uint32 = 0x0f000000
	MarkShift         = 24
	MarkDirect uint32 = 0x0e000000
	// MarkZapret routes like MarkDirect, but the first packets of each flow
	// go through nfqws2 (zapret2) for DPI bypass.
	MarkZapret uint32 = 0x0d000000
	// DesyncMark is what nfqws2 puts on packets it generates.
	DesyncMark uint32 = 0x40000000
)

// TunnelMark returns the fwmark of the tunnel with this 1-based index (1..12).
// Out-of-range indices return 0 so they never collide with MarkZapret/MarkDirect.
func TunnelMark(index int) uint32 {
	if index < 1 || index > 12 {
		return 0
	}
	return uint32(index) << MarkShift
}

// MarkedDialer returns a dialer whose sockets carry mark. Mark 0 leaves
// sockets unmarked.
func MarkedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if mark != 0 {
		dialer.Control = func(_, _ string, raw syscall.RawConn) error {
			var controlErr error
			err := raw.Control(func(fd uintptr) {
				controlErr = setMark(int(fd), mark)
			})
			if err != nil {
				return err
			}
			return controlErr
		}
	}
	return dialer
}

// MarkedListenConfig returns a ListenConfig whose sockets carry mark.
func MarkedListenConfig(mark uint32) net.ListenConfig {
	lc := net.ListenConfig{}
	if mark != 0 {
		lc.Control = func(_, _ string, raw syscall.RawConn) error {
			var controlErr error
			err := raw.Control(func(fd uintptr) {
				controlErr = setMark(int(fd), mark)
			})
			if err != nil {
				return err
			}
			return controlErr
		}
	}
	return lc
}

// DirectHTTPClient never goes through a tunnel, so list downloads and WARP
// registration work while tunnels are down or fail closed.
func DirectHTTPClient(timeout time.Duration) *http.Client {
	return directHTTPClient(timeout, nil)
}

// DirectHTTPClientWithBootstrap resolves hostnames directly against the given
// IP:port DNS servers (marked direct) to avoid looping through dnsmasq/flowcloudd.
func DirectHTTPClientWithBootstrap(timeout time.Duration, dnsServers []string) *http.Client {
	var resolver *net.Resolver
	if len(dnsServers) > 0 {
		dialer := MarkedDialer(MarkDirect, 4*time.Second)
		resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var lastErr error
				for _, server := range dnsServers {
					conn, err := dialer.DialContext(ctx, network, server)
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				return nil, lastErr
			},
		}
	}
	return directHTTPClient(timeout, resolver)
}

func directHTTPClient(timeout time.Duration, resolver *net.Resolver) *http.Client {
	dialer := MarkedDialer(MarkDirect, 15*time.Second)
	dialer.Resolver = resolver
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}
