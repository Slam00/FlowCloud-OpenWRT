//go:build !linux

package tunnel

import (
	"errors"
	"net/netip"

	"flowcloud-openwrt/internal/warp"
)

// MasqueSupported reports whether /dev/net/tun (kmod-tun) is available.
func MasqueSupported() bool { return false }

// MasqueDevice is only implemented on Linux.
type MasqueDevice struct{}

func OpenMasqueDevice(string, netip.Addr, *warp.MasqueSession) (*MasqueDevice, error) {
	return nil, errors.New("MASQUE TUN is only supported on Linux")
}

func (m *MasqueDevice) Done() <-chan struct{} { return nil }
func (m *MasqueDevice) Close()                {}
