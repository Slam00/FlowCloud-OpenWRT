//go:build linux

package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	connectip "github.com/Diniboy1123/connect-ip-go"

	"flowcloud-openwrt/internal/system"
	"flowcloud-openwrt/internal/warp"
)

const (
	tunDevicePath = "/dev/net/tun"
	ifNameSize    = 16
	iffTUN        = 0x0001
	iffNoPI       = 0x1000
	tunSetIFF     = 0x400454ca
	masqueBufSize = 4096
)

type ifReq struct {
	name  [ifNameSize]byte
	flags uint16
	pad   [22]byte
}

// MasqueSupported reports whether /dev/net/tun (kmod-tun) is available.
func MasqueSupported() bool {
	fd, err := syscall.Open(tunDevicePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return true
}

// MasqueDevice pumps IPv4 packets between a Linux TUN interface and a
// Cloudflare MASQUE CONNECT-IP session.
type MasqueDevice struct {
	device  string
	file    *os.File
	session *warp.MasqueSession
	done    chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
}

// OpenMasqueDevice creates a Linux TUN interface named device, configures addr
// and MTU, and starts bidirectional packet pumps with session.
func OpenMasqueDevice(device string, addr netip.Addr, session *warp.MasqueSession) (*MasqueDevice, error) {
	if len(device) == 0 || len(device) >= ifNameSize {
		return nil, fmt.Errorf("invalid TUN device name %q", device)
	}
	if !addr.Is4() {
		return nil, errors.New("MASQUE TUN requires an IPv4 address")
	}
	if session == nil || session.IPConn == nil {
		return nil, errors.New("MASQUE session is nil")
	}
	if system.LinkExists(device) {
		_, _ = system.Run("ip", "link", "del", "dev", device)
	}
	fd, err := syscall.Open(tunDevicePath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s (is kmod-tun installed?): %w", tunDevicePath, err)
	}
	var req ifReq
	copy(req.name[:], device)
	req.flags = iffTUN | iffNoPI
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIFF, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", device, errno)
	}
	file := os.NewFile(uintptr(fd), tunDevicePath)
	cleanup := func() {
		_ = file.Close()
		_, _ = system.Run("ip", "link", "del", "dev", device)
	}
	if _, err := system.Run("ip", "link", "set", "dev", device, "mtu", fmt.Sprint(MTU)); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := system.Run("ip", "address", "replace", addr.String()+"/32", "dev", device); err != nil {
		cleanup()
		return nil, err
	}
	if _, err := system.Run("ip", "link", "set", "dev", device, "up"); err != nil {
		cleanup()
		return nil, err
	}

	m := &MasqueDevice{
		device:  device,
		file:    file,
		session: session,
		done:    make(chan struct{}),
	}
	fail := func() {
		m.once.Do(func() { close(m.done) })
	}

	// Outbound: TUN -> MASQUE (with ICMP Packet Too Big injection back to kernel).
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		buf := make([]byte, masqueBufSize)
		for {
			n, err := m.file.Read(buf)
			if err != nil {
				fail()
				return
			}
			if n == 0 {
				continue
			}
			icmp, writeErr := m.session.IPConn.WritePacket(buf[:n])
			if len(icmp) > 0 {
				_, _ = m.file.Write(icmp)
			}
			if writeErr != nil {
				var closeErr *connectip.CloseError
				if errors.As(writeErr, &closeErr) {
					fail()
					return
				}
			}
		}
	}()

	// Inbound: MASQUE -> TUN.
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		buf := make([]byte, masqueBufSize)
		for {
			n, err := m.session.IPConn.ReadPacket(buf, true)
			if err != nil {
				fail()
				return
			}
			if n > 0 {
				if _, err := m.file.Write(buf[:n]); err != nil {
					fail()
					return
				}
			}
		}
	}()

	return m, nil
}

// Done closes when either packet pump exits.
func (m *MasqueDevice) Done() <-chan struct{} {
	return m.done
}

// Close terminates the pumps, closes the MASQUE session, and removes the TUN device.
func (m *MasqueDevice) Close() {
	if m == nil {
		return
	}
	m.once.Do(func() { close(m.done) })
	_ = m.file.Close()
	m.session.Close()
	m.wg.Wait()
	if system.LinkExists(m.device) {
		_, _ = system.Run("ip", "link", "del", "dev", m.device)
	}
}
