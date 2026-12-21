package nft

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRender(t *testing.T) {
	script := Ruleset{
		SourceInterfaces: []string{"br-lan"},
		RouteRouter:      true,
		Bypass:           []netip.Prefix{netip.MustParsePrefix("162.159.192.0/24")},
		Rules: []Rule{
			{Section: "yt", Mark: 0x01000000, Subnets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
			{Section: "ads", Block: true},
		},
		DNSTimeout:  time.Hour,
		ZapretQueue: 300,
		Redirects:   []Redirect{{Mark: 0x03000000, Port: 18103}},
	}.Render()
	for _, want := range []string{
		"delete table inet flowcloud",
		"set s_yt_dns {",
		"timeout 3600s",
		"elements = { 10.0.0.0/8 }",
		"ct mark and 0x0f000000 == 0x01000000 meta mark set mark or 0x01000000 return",
		"ct state != new return",
		"ip daddr @s_yt_dns meta mark set mark or 0x01000000 ct mark set ct mark or 0x01000000 counter return",
		"ip daddr @s_ads_dns counter drop",
		`iifname != { "br-lan" } return`,
		"type route hook output priority mangle",
		"tcp flags syn / syn,rst tcp option maxseg size set rt mtu",
		"tcp dport { 80, 443 } ct original packets 1-12 counter queue num 300 bypass",
		"tcp sport { 80, 443 } ct reply packets 1-12 counter queue num 300 bypass",
		"meta mark and 0x40000000 != 0 return",
		"type filter hook output priority -401",
		"meta mark and 0x0f000000 == 0x03000000 meta l4proto tcp counter redirect to :18103",
		"meta mark and 0x0f000000 == 0x03000000 udp dport 443 counter drop",
		"meta mark and 0x40000000 != 0 notrack",
		"type filter hook prerouting priority -101",
		"chain mss_reply_01000000 {}",
		"meta nfproto ipv4 ct direction reply ct mark and 0x0f000000 == 0x01000000 tcp flags syn,ack / syn,ack,rst jump mss_reply_01000000",
		"elements = { 162.159.192.0/24 }",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("rendered ruleset is missing %q\n%s", want, script)
		}
	}
}

func TestAdderBatchesAndRefreshes(t *testing.T) {
	var scripts []string
	adder := &Adder{window: time.Millisecond, run: func(script string) error {
		scripts = append(scripts, script)
		return nil
	}}
	done := make(chan error, 2)
	go func() {
		done <- adder.Add([]Element{{Set: "s_a_dns", Address: netip.MustParseAddr("1.1.1.1"), Timeout: time.Hour}})
	}()
	go func() {
		done <- adder.Add([]Element{{Set: "s_a_dns", Address: netip.MustParseAddr("1.0.0.1"), Timeout: 2 * time.Hour}})
	}()
	for index := 0; index < 2; index++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	joined := strings.Join(scripts, "")
	if !strings.Contains(joined, "destroy element inet flowcloud s_a_dns") || !strings.Contains(joined, "1.1.1.1 timeout 3600s") {
		t.Fatalf("unexpected scripts: %q", scripts)
	}
}

func TestUnmatchedLAN(t *testing.T) {
	r := Ruleset{RouteRouter: true, Rules: []Rule{{Section: "main", Mark: 0x04000000}, {Section: "ru", Mark: 0x0e000000}}}
	if strings.Contains(r.Render(), "unmatched") {
		t.Fatal("changed default routing")
	}
	r.Unmatched = []uint32{0x02000000, 0x04000000}
	s := r.Render()
	for _, want := range []string{
		"chain unmatched { counter drop; }", "chain mss_reply_02000000 {}",
		"ct mark and 0x0f000000 == 0x02000000 meta mark set mark or 0x02000000 return",
		"jump classify\n\t\tmeta mark and 0x0f000000 != 0 return",
		"ct state new ip daddr != @bypass fib daddr type unicast", "192.168.0.0/16",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("unmatched routing lacks %q", want)
		}
	}
	if strings.Count(s, "jump unmatched") != 1 || strings.Index(s, "jump unmatched") < strings.Index(s, "@s_ru_net") || strings.Index(s, "jump unmatched") > strings.Index(s, "chain output") {
		t.Fatal("unmatched must only run in prerouting after sections")
	}
}

func TestAdderQueuesDuringWrite(t *testing.T) {
	started := make(chan string, 3)
	release := make(chan struct{})
	adder := &Adder{window: time.Millisecond, run: func(script string) error {
		started <- script
		<-release
		return nil
	}}
	defer close(release)
	done := make(chan error, 3)
	add := func(address string) {
		done <- adder.Add([]Element{{Set: "s_ru_dns", Address: netip.MustParseAddr(address), Timeout: time.Hour}})
	}
	go add("192.0.2.1")
	<-started
	go add("192.0.2.2")
	go add("192.0.2.3")
	deadline := time.Now().Add(2 * time.Second)
	for {
		adder.mutex.Lock()
		n := len(adder.pending)
		adder.mutex.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pending updates did not accumulate")
		}
		time.Sleep(time.Millisecond)
	}
	release <- struct{}{}
	select {
	case script := <-started:
		if !strings.Contains(script, "192.0.2.2") || !strings.Contains(script, "192.0.2.3") {
			t.Fatalf("writes were not batched: %s", script)
		}
	case <-time.After(time.Second):
		t.Fatal("batch not flushed")
	}
	release <- struct{}{}
	for range 3 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("DNS caller still waiting")
		}
	}
}

func TestHardeningRulesAndElements(t *testing.T) {
	script := Ruleset{
		SourceInterfaces: []string{"br-lan"},
		TunnelMarks:      []uint32{0x01000000, 0x05000000},
		Unmatched:        []uint32{0x01000000},
		Bypass: []netip.Prefix{
			netip.MustParsePrefix("162.159.192.0/24"),
			netip.MustParsePrefix("162.159.192.0/24"),
		},
		Rules: []Rule{{Section: "yt", Mark: 0x01000000}},
	}.Render()
	if strings.Count(script, "162.159.192.0/24") != 1 {
		t.Fatalf("bypass prefix was not deduplicated:\n%s", script)
	}
	if !strings.Contains(script, "chain mss_reply_05000000 {}") {
		t.Fatalf("missing mss_reply chain for TunnelMarks:\n%s", script)
	}
	if !strings.Contains(script, "meta nfproto ipv6") || !strings.Contains(script, "counter drop") {
		t.Fatalf("missing IPv6 leak drop when unmatched is active:\n%s", script)
	}
	elems := []Element{
		{Set: "s_a_dns", Address: netip.MustParseAddr("1.1.1.1"), Timeout: time.Hour},
		{Set: "s_a_dns", Address: netip.MustParseAddr("1.1.1.1"), Timeout: 48 * time.Hour},
	}
	withDestroy := renderElementsMode(elems, true)
	if !strings.Contains(withDestroy, "destroy element") || !strings.Contains(withDestroy, "1.1.1.1 timeout 86400s") {
		t.Fatalf("unexpected render with destroy: %s", withDestroy)
	}
	withoutDestroy := renderElementsMode(elems, false)
	if strings.Contains(withoutDestroy, "destroy element") || !strings.Contains(withoutDestroy, "add element") {
		t.Fatalf("unexpected render without destroy: %s", withoutDestroy)
	}
}
