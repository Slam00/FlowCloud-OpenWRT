// Package tunnel drives the kernel AmneziaWG interface of a WARP tunnel and
// checks that tunnels pass traffic.
package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"os"
	"strings"
	"sync"
	"time"

	"flowcloud-openwrt/internal/netx"
	"flowcloud-openwrt/internal/system"
	"flowcloud-openwrt/internal/warp"
)

// MTU fits WARP + AWG3 padding over mobile, L2TP and PPPoE uplinks.
const MTU = 1240

var probeMutex sync.Mutex

// Kernel is a WARP tunnel carried by kmod-amneziawg.
type Kernel struct {
	Device  string
	KeyFile string
	// AWG3 applies the AmneziaWG 3 client parameters (warp/awg3.go); off, it
	// resets them on a device that had them.
	AWG3 bool
	// noAWG3 is set once awg refused the AmneziaWG 3 arguments (tools and
	// module before 3.x).
	noAWG3 bool
}

// Supported reports whether the kernel can create AmneziaWG interfaces.
func Supported() bool {
	if _, err := system.Run("awg", "--version"); err != nil {
		return false
	}
	probeMutex.Lock()
	defer probeMutex.Unlock()
	probe := fmt.Sprintf("fcp%d", os.Getpid()%10000)
	if system.LinkExists(probe) {
		_, _ = system.Run("ip", "link", "del", "dev", probe)
	}
	if _, err := system.Run("ip", "link", "add", "dev", probe, "type", "amneziawg"); err != nil {
		return false
	}
	_, _ = system.Run("ip", "link", "del", "dev", probe)
	return true
}

// Ensure creates and configures the device for the account. The device
// marks its encrypted packets as direct so they never re-enter a tunnel.
func (k *Kernel) Ensure(peer *warp.Peer) error {
	if !system.LinkExists(k.Device) {
		if _, err := system.Run("ip", "link", "add", "dev", k.Device, "type", "amneziawg"); err != nil {
			return err
		}
	}
	if _, err := system.Run("ip", "link", "set", "dev", k.Device, "mtu", fmt.Sprint(MTU)); err != nil {
		return err
	}
	wantAddr := peer.AddressV4.String() + "/32"
	if out, err := system.Run("ip", "-4", "-o", "address", "show", "dev", k.Device); err == nil {
		stale := false
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "inet" && fields[i+1] != wantAddr {
					stale = true
				}
			}
		}
		if stale {
			_, _ = system.Run("ip", "-4", "address", "flush", "dev", k.Device)
		}
	}
	if _, err := system.Run("ip", "address", "replace", wantAddr, "dev", k.Device); err != nil {
		return err
	}
	if _, err := system.Run("awg", "set", k.Device, "private-key", k.KeyFile, "fwmark", fmt.Sprintf("0x%x", netx.MarkDirect)); err != nil {
		return err
	}
	_, err := system.Run("ip", "link", "set", "dev", k.Device, "up")
	return err
}

// Apply switches the device to the selected endpoint and profile without
// taking it down. The peer is removed first: a kept peer would go on sending
// with its old session, which the new endpoint does not know, and WireGuard
// would only start a fresh handshake after about 15 silent seconds.
//
// Every apply also moves the device to a new random UDP source port. The
// ISP's DPI blocks a flow "source port -> endpoint" it once flagged: the
// handshake still gets through, the data does not, and a new handshake on
// the same port does not help (seen on the test router). Selection probes
// always use fresh ports, so without this the probes pass and the tunnel
// on its long-lived port fails.
func (k *Kernel) Apply(peer *warp.Peer, selection warp.Selection, publicKey string) error {
	_, _ = system.Run("awg", "set", k.Device, "peer", publicKey, "remove")
	// withAWG3 adds the AmneziaWG 3 arguments: the parameters when enabled,
	// else the values that reset them. Tools that predate AmneziaWG 3 know
	// neither, so after one refusal they are left out altogether.
	build := func(withAWG3 bool) []string {
		args := []string{"set", k.Device, "listen-port", "0"}
		args = append(args, selection.Profile.AWGArgs()...)
		keepalive := warp.Keepalive(false)
		if withAWG3 {
			var seed [8]byte
			var s int64
			if _, err := rand.Read(seed[:]); err == nil {
				s = int64(binary.LittleEndian.Uint64(seed[:]))
			} else {
				s = time.Now().UnixNano()
			}
			args = append(args, warp.AWG3Args(k.AWG3, mrand.New(mrand.NewSource(s)))...)
			keepalive = warp.Keepalive(k.AWG3)
		}
		return append(args, "peer", publicKey, "endpoint", selection.Endpoint,
			"allowed-ips", "0.0.0.0/0", "persistent-keepalive", keepalive)
	}
	if k.noAWG3 {
		_, err := system.Run("awg", build(false)...)
		return err
	}
	_, err := system.Run("awg", build(true)...)
	if err == nil {
		return nil
	}
	if _, plainErr := system.Run("awg", build(false)...); plainErr != nil {
		return err
	}
	if isUnsupportedAWG3Error(err) {
		k.noAWG3 = true
		log.Printf("tunnel %s: awg does not take the AmneziaWG 3 parameters (%v); the tunnel runs without them. Update kmod-amneziawg and amneziawg-tools to 3.x to use them", k.Device, err)
	}
	return nil
}

func isUnsupportedAWG3Error(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{"unknown", "invalid", "unrecognized", "not supported", "unsupported", "option"} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// Remove deletes the device.
func (k *Kernel) Remove() {
	if system.LinkExists(k.Device) {
		_, _ = system.Run("ip", "link", "del", "dev", k.Device)
	}
}

// Endpoints returns the peer endpoints of a WireGuard/AmneziaWG device, so
// they can bypass routing. Other devices return nothing.
func Endpoints(device string) []string {
	var output string
	var err error
	for _, tool := range []string{"awg", "wg"} {
		output, err = system.Run(tool, "show", device, "endpoints")
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil
	}
	var endpoints []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] != "(none)" {
			endpoints = append(endpoints, fields[1])
		}
	}
	return endpoints
}

// pingTarget answers a plain HTTP request from the same Cloudflare edge as
// the WARP endpoint.
const pingTarget = "1.1.1.1:80"

// pingRequest is a HEAD the edge answers with a redirect of a few hundred
// bytes.
const pingRequest = "HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nUser-Agent: flowcloud\r\nConnection: close\r\n\r\n"

// Ping checks the tunnel with this mark and returns the round trip of its
// TCP handshake. A handshake alone is not proof: a WARP endpoint has been
// seen completing TCP handshakes while no reply with data came back (found
// by WindseekerTunnel), so Ping also sends a request and waits for the
// start of the response.
func Ping(ctx context.Context, mark uint32, timeout time.Duration) (time.Duration, error) {
	pingContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := netx.MarkedDialer(mark, timeout)
	started := time.Now()
	connection, err := dialer.DialContext(pingContext, "tcp4", pingTarget)
	if err != nil {
		return 0, err
	}
	defer connection.Close()
	stopClose := context.AfterFunc(pingContext, func() {
		_ = connection.Close()
	})
	defer stopClose()
	elapsed := time.Since(started)
	if deadline, ok := pingContext.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	if _, err := io.WriteString(connection, pingRequest); err != nil {
		return 0, fmt.Errorf("send through tunnel: %w", err)
	}
	reply := make([]byte, 8)
	if _, err := io.ReadFull(connection, reply); err != nil {
		return 0, fmt.Errorf("no data through tunnel: %w", err)
	}
	if !strings.HasPrefix(string(reply), "HTTP/1.") {
		return 0, errors.New("unexpected reply through tunnel")
	}
	return elapsed, nil
}
