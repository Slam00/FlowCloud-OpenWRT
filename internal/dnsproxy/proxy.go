package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"flowcloud-openwrt/internal/nft"
)

// Route is what the proxy needs to know about a section.
type Route struct {
	Section string
	// Watch records the section's resolved hosts in Proxy.Recent.
	Watch bool
}

// State is swapped atomically when lists or sections change.
type State struct {
	Matcher *Matcher
	Routes  []Route
}

// Stats are exported for the status page.
type Stats struct {
	Queries  atomic.Uint64
	Matched  atomic.Uint64
	Learned  atomic.Uint64
	Failures atomic.Uint64
}

type Proxy struct {
	Listen             string
	Upstreams          []Upstream
	StripAAAA          bool
	StripUnmatchedAAAA bool
	MinTimeout         time.Duration
	Adder              interface {
		Add([]nft.Element) error
	}
	Stats Stats
	// Recent collects the hosts of watched sections.
	Recent *Recent

	state    atomic.Pointer[State]
	listenMu sync.Mutex
	packet   net.PacketConn
	listener net.Listener
}

// SetState replaces the matcher and routes.
func (p *Proxy) SetState(state *State) { p.state.Store(state) }

// Start binds the UDP and TCP listeners synchronously so callers can fail
// before redirecting system DNS to this proxy.
func (p *Proxy) Start() error {
	p.listenMu.Lock()
	defer p.listenMu.Unlock()
	if p.packet != nil && p.listener != nil {
		return nil
	}
	packet, err := net.ListenPacket("udp", p.Listen)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", p.Listen)
	if err != nil {
		_ = packet.Close()
		return err
	}
	p.packet = packet
	p.listener = listener
	return nil
}

// Close closes any bound listeners.
func (p *Proxy) Close() {
	p.listenMu.Lock()
	packet, listener := p.packet, p.listener
	p.packet, p.listener = nil, nil
	p.listenMu.Unlock()
	if packet != nil {
		_ = packet.Close()
	}
	if listener != nil {
		_ = listener.Close()
	}
}

const (
	maxUDPQueries = 128
	maxTCPConns   = 64
)

var udpReadPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 65535)
		return &buf
	},
}

// Serve listens on UDP and TCP until ctx ends.
func (p *Proxy) Serve(ctx context.Context) error {
	if err := p.Start(); err != nil {
		return err
	}
	p.listenMu.Lock()
	packet, listener := p.packet, p.listener
	p.listenMu.Unlock()
	defer p.Close()

	stopClose := context.AfterFunc(ctx, func() {
		p.Close()
	})
	defer stopClose()

	var wait sync.WaitGroup
	wait.Add(1)
	go func() {
		defer wait.Done()
		p.serveTCP(ctx, listener)
	}()

	udpSlots := make(chan struct{}, maxUDPQueries)
	buffer := make([]byte, 65535)
	for {
		count, address, err := packet.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() != nil {
				wait.Wait()
				return nil
			}
			continue
		}
		query := append([]byte(nil), buffer[:count]...)
		select {
		case udpSlots <- struct{}{}:
			wait.Add(1)
			go func() {
				defer wait.Done()
				defer func() { <-udpSlots }()
				if response := p.Handle(ctx, query); response != nil {
					_, _ = packet.WriteTo(response, address)
				}
			}()
		default:
			var parser dnsmessage.Parser
			if header, err := parser.Start(query); err == nil {
				p.Stats.Failures.Add(1)
				if response := servfail(header, query); response != nil {
					_, _ = packet.WriteTo(response, address)
				}
			}
		}
	}
}

func (p *Proxy) serveTCP(ctx context.Context, listener net.Listener) {
	var connMu sync.Mutex
	active := map[net.Conn]struct{}{}
	stopConns := context.AfterFunc(ctx, func() {
		connMu.Lock()
		for conn := range active {
			_ = conn.Close()
		}
		connMu.Unlock()
	})
	defer stopConns()

	tcpSlots := make(chan struct{}, maxTCPConns)
	var wait sync.WaitGroup
	defer wait.Wait()

	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		select {
		case tcpSlots <- struct{}{}:
		default:
			_ = connection.Close()
			continue
		}
		connMu.Lock()
		if ctx.Err() != nil {
			connMu.Unlock()
			_ = connection.Close()
			<-tcpSlots
			return
		}
		active[connection] = struct{}{}
		connMu.Unlock()

		wait.Add(1)
		go func(conn net.Conn) {
			defer wait.Done()
			defer func() { <-tcpSlots }()
			defer func() {
				connMu.Lock()
				delete(active, conn)
				connMu.Unlock()
				_ = conn.Close()
			}()
			var header [2]byte
			for {
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				length := binary.BigEndian.Uint16(header[:])
				if length < 12 {
					return
				}
				query := make([]byte, length)
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				response := p.Handle(ctx, query)
				if response == nil {
					return
				}
				frame := make([]byte, 2+len(response))
				binary.BigEndian.PutUint16(frame, uint16(len(response)))
				copy(frame[2:], response)
				if _, err := conn.Write(frame); err != nil {
					return
				}
			}
		}(connection)
	}
}

// Handle answers one query. A query for a routed domain learns its IPv4
// addresses before the answer is released.
func (p *Proxy) Handle(ctx context.Context, query []byte) []byte {
	p.Stats.Queries.Add(1)
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return p.forward(ctx, query, header)
	}
	state := p.state.Load()
	section, matched := 0, false
	if state != nil {
		section, matched = state.Matcher.Match(question.Name.String())
	}
	if !matched {
		if p.StripUnmatchedAAAA && isBypassRecordType(question.Type) {
			return emptyAnswer(header, question)
		}
		return p.forward(ctx, query, header)
	}
	p.Stats.Matched.Add(1)
	if p.StripAAAA && isBypassRecordType(question.Type) {
		// Routing is IPv4: without AAAA/HTTPS/SVCB answers the client cannot
		// bypass the tunnel over IPv6 or alternate endpoints.
		return emptyAnswer(header, question)
	}
	response := p.forward(ctx, query, header)
	if response == nil || section >= len(state.Routes) {
		return response
	}
	addresses, ttl := ipv4Answers(response)
	if len(addresses) == 0 {
		return response
	}
	if state.Routes[section].Watch && p.Recent != nil {
		p.Recent.note(question.Name.String(), addresses)
	}
	if p.Adder == nil {
		return response
	}
	timeout := time.Duration(ttl) * time.Second
	if timeout < p.MinTimeout {
		timeout = p.MinTimeout
	}
	set := nft.DNSSet(state.Routes[section].Section)
	elements := make([]nft.Element, len(addresses))
	for index, address := range addresses {
		elements[index] = nft.Element{Set: set, Address: address, Timeout: timeout}
	}
	if err := p.Adder.Add(elements); err != nil {
		log.Printf("dns: learn %s: %v", question.Name, err)
	} else {
		p.Stats.Learned.Add(uint64(len(elements)))
	}
	return response
}

func isBypassRecordType(qtype dnsmessage.Type) bool {
	return qtype == dnsmessage.TypeAAAA || qtype == dnsmessage.Type(64) || qtype == dnsmessage.Type(65)
}

func (p *Proxy) forward(ctx context.Context, query []byte, header dnsmessage.Header) []byte {
	var lastErr error
	var fallback []byte
	for _, upstream := range p.Upstreams {
		exchangeContext, cancel := context.WithTimeout(ctx, 4*time.Second)
		response, err := upstream.Exchange(exchangeContext, query)
		cancel()
		if err == nil && len(response) >= 12 && response[0] == query[0] && response[1] == query[1] && response[2]&0x80 != 0 {
			rcode := dnsmessage.RCode(response[3] & 0x0f)
			switch rcode {
			case dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused, dnsmessage.RCodeFormatError, dnsmessage.RCodeNotImplemented:
				if fallback == nil {
					fallback = response
				}
				continue
			default:
				return response
			}
		}
		if err == nil {
			err = errors.New("mismatched answer")
		}
		lastErr = err
	}
	if fallback != nil {
		return fallback
	}
	p.Stats.Failures.Add(1)
	if lastErr != nil {
		log.Printf("dns: all upstreams failed: %v", lastErr)
	}
	return servfail(header, query)
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
	multicastPrefix = netip.MustParsePrefix("224.0.0.0/3")
)

// ipv4Answers returns the A records of a successful response and their smallest TTL.
func ipv4Answers(response []byte) ([]netip.Addr, uint32) {
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil || header.RCode != dnsmessage.RCodeSuccess {
		return nil, 0
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, 0
	}
	var addresses []netip.Addr
	minTTL := uint32(0)
	hasTTL := false
	for {
		answerHeader, err := parser.AnswerHeader()
		if err != nil {
			break
		}
		if answerHeader.Type != dnsmessage.TypeA {
			_ = parser.SkipAnswer()
			continue
		}
		record, err := parser.AResource()
		if err != nil {
			break
		}
		address := netip.AddrFrom4(record.A)
		if address.IsUnspecified() || address.IsLoopback() || address.IsPrivate() ||
			cgnatPrefix.Contains(address) || linkLocalPrefix.Contains(address) || multicastPrefix.Contains(address) {
			continue
		}
		addresses = append(addresses, address)
		if !hasTTL || answerHeader.TTL < minTTL {
			minTTL = answerHeader.TTL
			hasTTL = true
		}
	}
	return addresses, minTTL
}

func emptyAnswer(header dnsmessage.Header, question dnsmessage.Question) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeSuccess,
	})
	_ = builder.StartQuestions()
	_ = builder.Question(question)
	message, err := builder.Finish()
	if err != nil {
		return nil
	}
	return message
}

func servfail(header dnsmessage.Header, query []byte) []byte {
	var parser dnsmessage.Parser
	_, _ = parser.Start(query)
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure,
	})
	_ = builder.StartQuestions()
	if question, err := parser.Question(); err == nil {
		_ = builder.Question(question)
	}
	message, err := builder.Finish()
	if err != nil {
		return nil
	}
	return message
}
