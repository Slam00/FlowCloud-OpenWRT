package daemon

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"

	"flowcloud-openwrt/internal/system"
)

const dnsmasqSection = "dhcp.@dnsmasq[0]"

// dnsmasqBackup is what dnsmasq used before FlowCloud took over upstream DNS.
type dnsmasqBackup struct {
	Servers       []string `json:"servers"`
	NoResolv      string   `json:"noresolv"`
	AppliedServer string   `json:"applied_server,omitempty"`
}

// dnsmasqServer is the server= value pointing at the proxy.
func dnsmasqServer(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if port == "53" {
		return host
	}
	return host + "#" + port
}

func currentDnsmasq() (dnsmasqBackup, error) {
	var backup dnsmasqBackup
	output, err := system.Run("uci", "-q", "show", dnsmasqSection+".server")
	if err == nil {
		_, raw, _ := strings.Cut(output, "=")
		for _, value := range strings.Fields(raw) {
			backup.Servers = append(backup.Servers, strings.Trim(value, "'"))
		}
	}
	backup.NoResolv, _ = system.Run("uci", "-q", "get", dnsmasqSection+".noresolv")
	return backup, nil
}

// takeOverDnsmasq points dnsmasq at the proxy, saving the previous upstream
// settings once so stopping FlowCloud can restore them.
func takeOverDnsmasq(listen, backupPath string) error {
	server := dnsmasqServer(listen)
	current, err := currentDnsmasq()
	if err != nil {
		return err
	}
	if len(current.Servers) == 1 && current.Servers[0] == server && current.NoResolv == "1" {
		return nil
	}
	if _, statErr := os.Stat(backupPath); errors.Is(statErr, os.ErrNotExist) {
		current.AppliedServer = server
		data, _ := json.Marshal(current)
		tmp := backupPath + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, backupPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	} else if data, readErr := os.ReadFile(backupPath); readErr == nil {
		var saved dnsmasqBackup
		if json.Unmarshal(data, &saved) == nil && saved.AppliedServer != server {
			saved.AppliedServer = server
			if updated, marshalErr := json.Marshal(saved); marshalErr == nil {
				tmp := backupPath + ".tmp"
				if os.WriteFile(tmp, updated, 0o600) == nil {
					_ = os.Rename(tmp, backupPath)
				}
			}
		}
	}
	_, _ = system.Run("uci", "-q", "delete", dnsmasqSection+".server")
	if _, err := system.Run("uci", "add_list", dnsmasqSection+".server="+server); err != nil {
		return err
	}
	if _, err := system.Run("uci", "set", dnsmasqSection+".noresolv=1"); err != nil {
		return err
	}
	if _, err := system.Run("uci", "commit", "dhcp"); err != nil {
		return err
	}
	_, err = system.Run("/etc/init.d/dnsmasq", "restart")
	return err
}

// restoreDnsmasq puts back what takeOverDnsmasq saved.
func restoreDnsmasq(listen, backupPath string) error {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return nil
	}
	var backup dnsmasqBackup
	if err := json.Unmarshal(data, &backup); err != nil {
		return err
	}
	current, _ := currentDnsmasq()
	expected := backup.AppliedServer
	if expected == "" {
		expected = dnsmasqServer(listen)
	}
	// Only undo our own change: another service may have taken over since.
	if len(current.Servers) == 1 && current.Servers[0] == expected {
		_, _ = system.Run("uci", "-q", "delete", dnsmasqSection+".server")
		for _, value := range backup.Servers {
			if _, err := system.Run("uci", "add_list", dnsmasqSection+".server="+value); err != nil {
				return err
			}
		}
		if backup.NoResolv == "" {
			_, _ = system.Run("uci", "-q", "delete", dnsmasqSection+".noresolv")
		} else {
			if _, err := system.Run("uci", "set", dnsmasqSection+".noresolv="+backup.NoResolv); err != nil {
				return err
			}
		}
		if _, err := system.Run("uci", "commit", "dhcp"); err != nil {
			return err
		}
		if _, err := system.Run("/etc/init.d/dnsmasq", "restart"); err != nil {
			return err
		}
	}
	return os.Remove(backupPath)
}

// reloadDnsmasqCache asks dnsmasq to flush/reload its cache after list updates
// (best effort).
func reloadDnsmasqCache() {
	_, _ = system.Run("/etc/init.d/dnsmasq", "reload")
}
