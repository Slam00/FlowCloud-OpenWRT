package config

import (
	"testing"

	"flowcloud-openwrt/internal/uci"
)

func load(t *testing.T, text string) (*Config, error) {
	t.Helper()
	sections, err := uci.Parse("flowcloud", text)
	if err != nil {
		t.Fatal(err)
	}
	return FromUCI(sections)
}

func TestFromUCI(t *testing.T) {
	config, err := load(t, `flowcloud.settings=settings
flowcloud.settings.update_interval='12h'
flowcloud.warp=tunnel
flowcloud.warp.type='warp'
flowcloud.awg=tunnel
flowcloud.awg.type='interface'
flowcloud.awg.interface='Awg'
flowcloud.yt=section
flowcloud.yt.tunnel='warp'
flowcloud.yt.community_lists='youtube'
flowcloud.yt.domains_text='YouTube.com, *.ytimg.com
.googlevideo.com // comment
bad..domain'
flowcloud.yt.subnets_text='1.2.3.4 10.0.0.0/8 2001:db8::/32 nope'
flowcloud.ads=section
flowcloud.ads.action='block'
`)
	if err != nil {
		t.Fatal(err)
	}
	if config.Settings.UpdateInterval.Hours() != 12 {
		t.Fatalf("update interval = %s", config.Settings.UpdateInterval)
	}
	if len(config.Tunnels) != 2 || config.Tunnels[0].Device != "fcwarp" || config.Tunnels[0].Index != 1 || config.Tunnels[1].Device != "Awg" {
		t.Fatalf("tunnels = %+v %+v", config.Tunnels[0], config.Tunnels[1])
	}
	yt := config.Sections[0]
	want := []string{"googlevideo.com", "youtube.com", "ytimg.com"}
	if len(yt.Domains) != len(want) {
		t.Fatalf("domains = %q", yt.Domains)
	}
	for index := range want {
		if yt.Domains[index] != want[index] {
			t.Fatalf("domains = %q, want %q", yt.Domains, want)
		}
	}
	if len(yt.Subnets) != 2 || yt.Subnets[0].String() != "1.2.3.4/32" || yt.Subnets[1].String() != "10.0.0.0/8" {
		t.Fatalf("subnets = %v", yt.Subnets)
	}
	if len(yt.InvalidUserEntries) != 2 {
		t.Fatalf("invalid = %q", yt.InvalidUserEntries)
	}
	if config.Sections[1].Action != ActionBlock {
		t.Fatalf("action = %q", config.Sections[1].Action)
	}
}

func TestFromUCIRejectsUnknownTunnel(t *testing.T) {
	if _, err := load(t, "flowcloud.a=section\nflowcloud.a.tunnel='missing'\n"); err == nil {
		t.Fatal("a section routed to a missing tunnel must fail")
	}
	if _, err := load(t, "flowcloud.a=tunnel\nflowcloud.a.type='interface'\n"); err == nil {
		t.Fatal("an interface tunnel without an interface must fail")
	}
}

func TestNormalizeDomainKeepsZones(t *testing.T) {
	if domain, ok := NormalizeDomain(".ua"); !ok || domain != "ua" {
		t.Fatalf(".ua = %q %v", domain, ok)
	}
	if _, ok := NormalizeDomain("exa mple.com"); ok {
		t.Fatal("spaces are not allowed")
	}
}

func TestUnmatchedPriority(t *testing.T) {
	const input = `flowcloud.settings=settings
flowcloud.settings.unmatched_backup='awg' 'fin' 'warp'
flowcloud.warp=tunnel
flowcloud.warp.type='warp'
flowcloud.awg=tunnel
flowcloud.awg.type='interface'
flowcloud.awg.interface='Awg'
flowcloud.fin=tunnel
flowcloud.fin.type='interface'
flowcloud.fin.interface='awg_fin'
`
	cfg, err := load(t, input)
	if err != nil || len(cfg.Unmatched) != 0 {
		t.Fatalf("no primary should preserve direct routing: %v", err)
	}
	cfg, err = load(t, input+"flowcloud.settings.unmatched_tunnel='fin'\n")
	if err != nil || len(cfg.Unmatched) != 3 || cfg.Unmatched[0].Name != "fin" || cfg.Unmatched[1].Name != "awg" || cfg.Unmatched[2].Name != "warp" {
		t.Fatalf("primary then ordered backups: %#v %v", cfg, err)
	}
	cfg, err = load(t, input+"flowcloud.settings.unmatched_tunnel='awg'\nflowcloud.awg.enabled='0'\n")
	if err != nil || len(cfg.Unmatched) != 2 || cfg.Unmatched[0].Name != "fin" {
		t.Fatalf("disabled primary: %#v %v", cfg, err)
	}
	if _, err := load(t, input+"flowcloud.settings.unmatched_tunnel='missing'\n"); err == nil {
		t.Fatal("accepted a missing tunnel")
	}
}

func TestConfigHardening(t *testing.T) {
	if _, err := load(t, "flowcloud.a=section\nflowcloud.a.action='direct'\nflowcloud.a=section\nflowcloud.a.action='block'\n"); err == nil {
		t.Fatal("duplicate section name must fail")
	}
	if _, err := load(t, "flowcloud.bad-name=section\nflowcloud.bad-name.action='direct'\n"); err == nil {
		t.Fatal("invalid section name must fail")
	}
	if _, err := load(t, "flowcloud.w=tunnel\nflowcloud.w.type='warp'\nflowcloud.w.device='..'\n"); err == nil {
		t.Fatal("dot-dot device name must fail")
	}
	if _, err := load(t, "flowcloud.z=zapret\nflowcloud.z.binary='/tmp/evil'\n"); err == nil {
		t.Fatal("zapret binary outside /usr/lib/flowcloud/zapret2/ must fail")
	}
	if _, err := load(t, "flowcloud.z=zapret\nflowcloud.z.strategy='custom'\nflowcloud.z.custom_args='--qnum=1'\n"); err == nil {
		t.Fatal("forbidden custom zapret flag must fail")
	}
	cfg, err := load(t, `flowcloud.settings=settings
flowcloud.settings.unmatched_tunnel='w'
flowcloud.settings.unmatched_backup='missing' 'op' 'off'
flowcloud.w=tunnel
flowcloud.w.type='warp'
flowcloud.off=tunnel
flowcloud.off.type='interface'
flowcloud.off.interface='wg0'
flowcloud.off.enabled='0'
flowcloud.op=tunnel
flowcloud.op.type='opera'
flowcloud.op.enabled='0'
flowcloud.op.via='missing'
`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Unmatched) != 1 || cfg.Unmatched[0].Name != "w" {
		t.Fatalf("unmatched = %+v", cfg.Unmatched)
	}
	if !cfg.Tunnels[0].Masque {
		t.Fatal("WARP masque fallback should default to enabled")
	}
	public, bad := ParsePublicSubnets("1.1.1.1/32 10.0.0.0/8 100.64.0.0/10 192.168.1.0/24 224.0.0.0/4 8.8.8.0/24")
	if len(public) != 2 || len(bad) != 4 {
		t.Fatalf("ParsePublicSubnets = %v, bad %v", public, bad)
	}
}
