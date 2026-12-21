// Package nft renders and applies the daemon's nftables table. Everything
// lives in its own `inet flowcloud` table, so it never edits fw4 or podkop
// rules; the two fw4 include files the package installs only accept and
// masquerade packets carrying a FlowCloud tunnel mark.
package nft

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flowcloud-openwrt/internal/netx"
)

const Table = "flowcloud"

// Rule describes how one section marks traffic.
type Rule struct {
	Section string
	// Mark is the tunnel mark, netx.MarkDirect for "direct" sections, or 0
	// for "block" sections, which drop instead.
	Mark  uint32
	Block bool
	// Subnets are loaded into the static set; domain IPs are added at
	// runtime by the DNS proxy.
	Subnets []netip.Prefix
}

// Ruleset is the whole table.
type Ruleset struct {
	SourceInterfaces []string
	RouteRouter      bool
	// A non-nil slice enables the last LAN rule, even if all candidates are disabled.
	Unmatched []uint32
	// TunnelMarks ensures mss_reply_<mark> exists for every running tunnel,
	// including Opera carrier ("via") tunnels that no section references directly.
	TunnelMarks []uint32
	// Bypass contains the current tunnel endpoints, including the WARP peer.
	Bypass []netip.Prefix
	Rules  []Rule
	// DNSTimeout is the default lifetime of IPs learned from DNS.
	DNSTimeout time.Duration
	// ZapretQueue is the NFQUEUE of nfqws2; 0 leaves "zapret" sections
	// going direct without DPI bypass.
	ZapretQueue int
	// Redirects send the TCP of a tunnel mark to a local transparent proxy
	// (Opera tunnels); their QUIC is dropped so apps fall back to TCP.
	Redirects []Redirect
}

// Redirect is one tunnel mark served by a local proxy port.
type Redirect struct {
	Mark uint32
	Port int
}

// zapretPackets is how many packets of a flow nfqws2 sees in each direction:
// enough for the handshake and the first request, little CPU afterwards.
const zapretPackets = 12

// DNSSet and NetSet name a section's sets.
func DNSSet(section string) string { return "s_" + section + "_dns" }
func NetSet(section string) string { return "s_" + section + "_net" }

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, ", ")
}

func prefixList(prefixes []netip.Prefix) string {
	sorted := append([]netip.Prefix(nil), prefixes...)
	sort.Slice(sorted, func(i, j int) bool {
		if c := sorted[i].Addr().Compare(sorted[j].Addr()); c != 0 {
			return c < 0
		}
		return sorted[i].Bits() < sorted[j].Bits()
	})
	parts := make([]string, 0, len(sorted))
	for index, prefix := range sorted {
		if index > 0 && sorted[index-1] == prefix {
			continue
		}
		parts = append(parts, prefix.String())
	}
	return strings.Join(parts, ", ")
}

// Render returns an nft script that atomically replaces the table.
func (r Ruleset) Render() string {
	var b strings.Builder
	timeout := int(r.DNSTimeout / time.Second)
	if timeout < 60 {
		timeout = 3600
	}
	mask := fmt.Sprintf("0x%08x", netx.MarkMask)
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", Table, Table, Table)
	fmt.Fprintf(&b, "\tset bypass {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n")
	if len(r.Bypass) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", prefixList(r.Bypass))
	}
	b.WriteString("\t}\n")
	for _, rule := range r.Rules {
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\ttimeout %ds\n\t\tsize 262144\n\t}\n", DNSSet(rule.Section), timeout)
		fmt.Fprintf(&b, "\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n", NetSet(rule.Section))
		if len(rule.Subnets) > 0 {
			fmt.Fprintf(&b, "\t\telements = { %s }\n", prefixList(rule.Subnets))
		}
		b.WriteString("\t}\n")
	}

	// classify: restore the connection's mark, otherwise classify new flows.
	b.WriteString("\tchain classify {\n")
	fmt.Fprintf(&b, "\t\tip daddr @bypass return\n")
	marks := map[uint32]bool{}
	for _, rule := range r.Rules {
		if !rule.Block && rule.Mark != 0 {
			marks[rule.Mark] = true
		}
	}
	for _, mark := range r.Unmatched {
		marks[mark] = true
	}
	for _, mark := range r.TunnelMarks {
		if mark != 0 {
			marks[mark] = true
		}
	}
	sortedMarks := make([]uint32, 0, len(marks))
	for mark := range marks {
		sortedMarks = append(sortedMarks, mark)
	}
	sort.Slice(sortedMarks, func(i, j int) bool { return sortedMarks[i] < sortedMarks[j] })
	for _, mark := range sortedMarks {
		fmt.Fprintf(&b, "\t\tct mark and %s == 0x%08x meta mark set mark or 0x%08x return\n", mask, mark, mark)
	}
	// Flows that started before an IP entered a set keep their route.
	b.WriteString("\t\tct state != new return\n")
	for _, rule := range r.Rules {
		for _, set := range []string{DNSSet(rule.Section), NetSet(rule.Section)} {
			if rule.Block {
				fmt.Fprintf(&b, "\t\tip daddr @%s counter drop comment %q\n", set, "section "+rule.Section)
				continue
			}
			fmt.Fprintf(&b, "\t\tip daddr @%s meta mark set mark or 0x%08x ct mark set ct mark or 0x%08x counter return comment %q\n",
				set, rule.Mark, rule.Mark, "section "+rule.Section)
		}
	}
	b.WriteString("\t}\n")

	if r.Unmatched != nil {
		b.WriteString("\tchain unmatched { counter drop; }\n")
	}
	b.WriteString("\tchain prerouting {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	if len(r.SourceInterfaces) > 0 {
		fmt.Fprintf(&b, "\t\tiifname != { %s } return\n", quoteList(r.SourceInterfaces))
	}
	fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 return\n", mask)
	b.WriteString("\t\tmeta nfproto ipv4 jump classify\n")
	if r.Unmatched != nil {
		// Only new LAN flows that no section claimed. Router-originated traffic
		// (including tunnel setup) must never be captured by this last rule.
		fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 return\n", mask)
		b.WriteString("\t\tmeta nfproto ipv4 ct state new ip daddr != @bypass fib daddr type unicast ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 } jump unmatched\n")
		// Drop unmatched global unicast IPv6 from LAN so dual-stack clients fall
		// back to IPv4 through the unmatched tunnel (or fail closed) instead of leaking.
		b.WriteString("\t\tmeta nfproto ipv6 ct state new fib daddr type unicast ip6 daddr != { ::1/128, fc00::/7, fe80::/10, ff00::/8 } counter drop\n")
	}
	b.WriteString("\t}\n")

	isTunnelMark := func(mark uint32) bool {
		return mark != 0 && mark != netx.MarkDirect && mark != netx.MarkZapret
	}
	for _, mark := range sortedMarks {
		if isTunnelMark(mark) {
			fmt.Fprintf(&b, "\tchain %s {}\n", replyMSSChain(mark))
		}
	}
	// The outgoing path already has the tunnel route and its MTU. The reply
	// is routed to the LAN, so use the original connection's tunnel instead.
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 meta mark and %s != 0x%08x meta mark and %s != 0x%08x tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
		mask, mask, netx.MarkDirect, mask, netx.MarkZapret)
	for _, mark := range sortedMarks {
		if isTunnelMark(mark) {
			fmt.Fprintf(&b, "\t\tmeta nfproto ipv4 ct direction reply ct mark and %s == 0x%08x tcp flags syn,ack / syn,ack,rst jump %s\n",
				mask, mark, replyMSSChain(mark))
		}
	}
	b.WriteString("\t}\n")

	if r.ZapretQueue > 0 {
		zapret := fmt.Sprintf("0x%08x", netx.MarkZapret)
		desync := fmt.Sprintf("0x%08x", netx.DesyncMark)
		queue := fmt.Sprintf("counter queue num %d bypass", r.ZapretQueue)
		// After NAT, like zapret's POSTNAT mode. Packets nfqws2 generated carry
		// its desync mark and must not be queued again.
		b.WriteString("\tchain zapret_post {\n\t\ttype filter hook postrouting priority 101; policy accept;\n")
		fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 return\n", desync)
		fmt.Fprintf(&b, "\t\tmeta mark and %s != %s return\n", mask, zapret)
		// The daemon's own test sockets carry the mark without a ct mark.
		fmt.Fprintf(&b, "\t\tct mark set ct mark or %s\n", zapret)
		fmt.Fprintf(&b, "\t\ttcp dport { 80, 443 } ct original packets 1-%d %s\n", zapretPackets, queue)
		fmt.Fprintf(&b, "\t\tudp dport 443 ct original packets 1-%d %s\n", zapretPackets, queue)
		b.WriteString("\t}\n")
		// Replies (SYN,ACK TTL for autottl, server hello) before NAT undoes
		// masquerading (dstnat is -100), so nfqws2 sees the same addresses
		// in both directions, like zapret's PRENAT chain.
		b.WriteString("\tchain zapret_pre {\n\t\ttype filter hook prerouting priority -101; policy accept;\n")
		fmt.Fprintf(&b, "\t\tct mark and %s != %s return\n", mask, zapret)
		fmt.Fprintf(&b, "\t\ttcp sport { 80, 443 } ct reply packets 1-%d %s\n", zapretPackets, queue)
		fmt.Fprintf(&b, "\t\tudp sport 443 ct reply packets 1-%d %s\n", zapretPackets, queue)
		b.WriteString("\t}\n")
		// Packets nfqws2 sends carry the post-NAT source of a forwarded flow.
		// Tracked, they would open a new conntrack entry and masquerading
		// would move them to another source port, so the server never saw
		// them: LAN clients failed while the router's own tests passed.
		b.WriteString("\tchain zapret_notrack {\n\t\ttype filter hook output priority -401; policy accept;\n")
		fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 notrack\n", desync)
		b.WriteString("\t}\n")
	}

	if len(r.Redirects) > 0 {
		// After classify (mangle) has set the mark of new connections.
		b.WriteString("\tchain proxy_redirect {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
		for _, redirect := range r.Redirects {
			fmt.Fprintf(&b, "\t\tmeta mark and %s == 0x%08x meta l4proto tcp counter redirect to :%d\n", mask, redirect.Mark, redirect.Port)
		}
		b.WriteString("\t}\n")
		b.WriteString("\tchain proxy_quic {\n\t\ttype filter hook prerouting priority mangle + 5; policy accept;\n")
		for _, redirect := range r.Redirects {
			fmt.Fprintf(&b, "\t\tmeta mark and %s == 0x%08x udp dport 443 counter drop\n", mask, redirect.Mark)
		}
		b.WriteString("\t}\n")
	}

	if r.RouteRouter {
		b.WriteString("\tchain output {\n\t\ttype route hook output priority mangle; policy accept;\n")
		// Packets nfqws2 generated belong to flows already classified.
		fmt.Fprintf(&b, "\t\tmeta mark and 0x%08x != 0 return\n", netx.DesyncMark)
		// Sockets that already carry a mark (WireGuard with fwmark, the
		// daemon's own direct sockets, health checks) choose their route.
		fmt.Fprintf(&b, "\t\tmeta mark and %s != 0 return\n", mask)
		b.WriteString("\t\toifname \"lo\" return\n")
		b.WriteString("\t\tmeta nfproto ipv4 jump classify\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func replyMSSChain(mark uint32) string { return fmt.Sprintf("mss_reply_%08x", mark) }

// SetReplyMSS sizes client-to-server TCP segments using the tunnel's MTU.
func SetReplyMSS(mark uint32, mtu int) error {
	const ipv4TCPHeaders = 40
	chain := replyMSSChain(mark)
	script := fmt.Sprintf("flush chain inet %s %s\n", Table, chain)
	if mss := mtu - ipv4TCPHeaders; mss > 0 && mss < 65535 {
		script += fmt.Sprintf("add rule inet %s %s tcp option maxseg size > %d tcp option maxseg size set %d\n", Table, chain, mss, mss)
	}
	return Apply(script)
}

// SetUnmatched switches only future connections. Keep the table, counters
// of explicit sections and DNS sets intact during failover.
func SetUnmatched(mark uint32) error {
	rule := "counter drop"
	if mark != 0 {
		rule = fmt.Sprintf("meta mark set mark or 0x%08x ct mark set ct mark or 0x%08x counter return", mark, mark)
	}
	return Apply(fmt.Sprintf("flush chain inet %s unmatched\nadd rule inet %s unmatched %s\n", Table, Table, rule))
}

// A single nft writer can use over 15 MiB loading a large interval set.
// Keep DNS batches, list refreshes and startup changes from competing for RAM.
var applyMutex sync.Mutex

// destroySupported caches whether the running kernel supports `nft destroy element`
// (added in Linux 6.3; OpenWrt 23.05 uses Linux 5.15). 0=unknown, 1=yes, -1=no.
var destroySupported atomic.Int32

const (
	nftCommandTimeout = 30 * time.Second
	maxElementTimeout = 24 * time.Hour
)

// Apply loads the ruleset atomically.
func Apply(script string) error {
	applyMutex.Lock()
	defer applyMutex.Unlock()
	return applyLocked(script)
}

func applyLocked(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// applyElements applies DNS set updates, automatically falling back from
// `destroy element` + `add element` to plain `add element` on Linux < 6.3 kernels.
func applyElements(elements []Element, runner func(string) error) error {
	if len(elements) == 0 {
		return nil
	}
	useDestroy := destroySupported.Load() >= 0
	err := runner(renderElementsMode(elements, useDestroy))
	if err != nil && useDestroy && isDestroyUnsupportedError(err) {
		destroySupported.Store(-1)
		return runner(renderElementsMode(elements, false))
	}
	if err == nil && useDestroy && destroySupported.Load() == 0 {
		destroySupported.Store(1)
	}
	return err
}

func isDestroyUnsupportedError(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not supported") ||
		strings.Contains(msg, "unknown") ||
		strings.Contains(msg, "syntax error") ||
		strings.Contains(msg, "destroy")
}

// Delete removes the table; a missing table is not an error.
func Delete() error {
	applyMutex.Lock()
	defer applyMutex.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), nftCommandTimeout)
	defer cancel()
	_ = exec.CommandContext(ctx, "nft", "delete", "table", "inet", Table).Run()
	return nil
}

// Element is one learned address.
type Element struct {
	Set     string
	Address netip.Addr
	Timeout time.Duration
}

// Adder batches set additions from concurrent DNS answers into one nft call.
// Add blocks until the batch containing its elements is applied, so a client
// never connects before its IP is in the set.
type Adder struct {
	mutex   sync.Mutex
	pending []Element
	waiters []chan error
	timer   *time.Timer
	window  time.Duration
	run     func(script string) error
	closed  bool
	wg      sync.WaitGroup
}

func NewAdder() *Adder {
	return &Adder{window: 3 * time.Millisecond, run: Apply}
}

func (a *Adder) Add(elements []Element) error {
	if len(elements) == 0 {
		return nil
	}
	done := make(chan error, 1)
	a.mutex.Lock()
	if a.closed {
		a.mutex.Unlock()
		return fmt.Errorf("nft adder closed")
	}
	a.pending = append(a.pending, elements...)
	a.waiters = append(a.waiters, done)
	if a.timer == nil {
		a.wg.Add(1)
		a.timer = time.AfterFunc(a.window, a.flush)
	}
	a.mutex.Unlock()
	return <-done
}

// Close rejects new batches and waits for any active nft flush to complete.
func (a *Adder) Close() {
	a.mutex.Lock()
	a.closed = true
	a.mutex.Unlock()
	a.wg.Wait()
}

func (a *Adder) flush() {
	a.mutex.Lock()
	elements := a.pending
	waiters := a.waiters
	a.pending = nil
	a.waiters = nil
	// Keep the timer occupied while nft runs. Answers that arrive meanwhile
	// form one batch instead of queuing one nft process per timer window.
	a.mutex.Unlock()
	err := applyElements(elements, a.run)
	a.mutex.Lock()
	if len(a.pending) > 0 {
		a.timer.Reset(0)
		a.mutex.Unlock()
	} else {
		a.timer = nil
		a.mutex.Unlock()
		a.wg.Done()
	}
	for _, waiter := range waiters {
		waiter <- err
	}
}

// RenderElements renders deduplicated `destroy element` + `add element`
// statements grouped by set.
func RenderElements(elements []Element) string {
	return renderElementsMode(elements, true)
}

func renderElementsMode(elements []Element, useDestroy bool) string {
	type elemKey struct {
		set     string
		address netip.Addr
	}
	seen := make(map[elemKey]int, len(elements))
	type setEntry struct {
		address netip.Addr
		seconds int
	}
	bySet := map[string][]setEntry{}
	var order []string
	for _, element := range elements {
		timeout := element.Timeout
		if timeout > maxElementTimeout {
			timeout = maxElementTimeout
		}
		seconds := int(timeout / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		if _, ok := bySet[element.Set]; !ok {
			order = append(order, element.Set)
		}
		key := elemKey{set: element.Set, address: element.Address}
		if idx, exists := seen[key]; exists {
			if seconds > bySet[element.Set][idx].seconds {
				bySet[element.Set][idx].seconds = seconds
			}
			continue
		}
		seen[key] = len(bySet[element.Set])
		bySet[element.Set] = append(bySet[element.Set], setEntry{address: element.Address, seconds: seconds})
	}
	// `add` leaves an existing element's timeout alone; `destroy` (which
	// ignores missing elements on Linux >= 6.3) followed by `add` refreshes it in one batch.
	var b strings.Builder
	for _, set := range order {
		entries := bySet[set]
		adds := make([]string, len(entries))
		var dels []string
		if useDestroy {
			dels = make([]string, len(entries))
		}
		for index, entry := range entries {
			addr := entry.address.String()
			adds[index] = fmt.Sprintf("%s timeout %ds", addr, entry.seconds)
			if useDestroy {
				dels[index] = addr
			}
		}
		if useDestroy {
			fmt.Fprintf(&b, "destroy element inet %s %s { %s }\n", Table, set, strings.Join(dels, ", "))
		}
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", Table, set, strings.Join(adds, ", "))
	}
	return b.String()
}
