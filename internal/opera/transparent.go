//go:build linux

package opera

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"flowcloud-openwrt/internal/netx"
)

// Transparent accepts the TCP connections nftables redirects to Port and
// opens each original destination through the Opera proxy. The destination
// goes by host name when the first bytes carry one (TLS SNI or an HTTP Host
// header), so Opera resolves it near its exit; else by address.
//
// Google serves many sites from the same addresses, so the redirect also
// catches sites of other sections. Route, given the sniffed host ("" when
// there is none), sends those their own way.
type Transparent struct {
	Port   int
	Client *Client
	Name   string
	Route  func(host string, ip netip.Addr) Route

	active sync.WaitGroup
}

const (
	soOriginalDst = 80 // SO_ORIGINAL_DST
	sniffTimeout  = 3 * time.Second
	sniffBytes    = 16384
	maxConns      = 256
	idleTimeout   = 5 * time.Minute
)

// Serve listens until ctx ends.
func (t *Transparent) Serve(ctx context.Context) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(t.Port)))
	if err != nil {
		return err
	}
	stopClose := context.AfterFunc(ctx, func() {
		_ = listener.Close()
	})
	defer stopClose()

	slots := make(chan struct{}, maxConns)
	backoff := 5 * time.Millisecond
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				t.active.Wait()
				return nil
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				t.active.Wait()
				return nil
			case <-timer.C:
			}
			if backoff < time.Second {
				backoff *= 2
				if backoff > time.Second {
					backoff = time.Second
				}
			}
			continue
		}
		backoff = 5 * time.Millisecond
		select {
		case slots <- struct{}{}:
		default:
			_ = connection.Close()
			continue
		}
		t.active.Add(1)
		go func() {
			defer t.active.Done()
			defer func() { <-slots }()
			t.handle(ctx, connection.(*net.TCPConn))
		}()
	}
}

func (t *Transparent) handle(ctx context.Context, client *net.TCPConn) {
	defer client.Close()
	_ = client.SetKeepAlive(true)
	_ = client.SetKeepAlivePeriod(30 * time.Second)
	destination, err := originalDestination(client)
	if err != nil {
		return
	}
	// A connection made to the listener itself has no other destination.
	if local, ok := client.LocalAddr().(*net.TCPAddr); ok && local.AddrPort() == destination {
		return
	}
	_ = client.SetReadDeadline(time.Now().Add(sniffTimeout))
	reader := bufio.NewReaderSize(client, sniffBytes)
	peeked, peekErr := peekInitial(reader)
	_ = client.SetReadDeadline(time.Time{})
	if peekErr != nil && len(peeked) == 0 {
		return
	}
	target := destination.String()
	host := sniffHost(peeked)
	if host != "" {
		target = net.JoinHostPort(host, strconv.Itoa(int(destination.Port())))
	}
	route := Route{Opera: true}
	if t.Route != nil {
		route = t.Route(host, destination.Addr())
	}
	if route.Block {
		return
	}
	dialContext, cancel := context.WithTimeout(ctx, apiTimeout)
	var upstream net.Conn
	if route.Opera {
		upstream, err = t.Client.DialContext(dialContext, target)
	} else {
		// To the address the client chose, as if it had not come here.
		upstream, err = netx.MarkedDialer(route.Mark, apiTimeout).DialContext(dialContext, "tcp4", destination.String())
	}
	cancel()
	if err != nil {
		log.Printf("tunnel %s: %s: %v", t.Name, target, err)
		return
	}
	defer upstream.Close()
	if tcpUp, ok := upstream.(*net.TCPConn); ok {
		_ = tcpUp.SetKeepAlive(true)
		_ = tcpUp.SetKeepAlivePeriod(30 * time.Second)
	}

	stopClose := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopClose()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = copyWithIdle(upstream, reader, client, idleTimeout)
		if writer, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = writer.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = copyWithIdle(client, upstream, upstream, idleTimeout)
		_ = client.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	// One direction ended; give the other a bounded time to finish.
	_ = client.SetReadDeadline(time.Now().Add(time.Minute))
	_ = upstream.SetReadDeadline(time.Now().Add(time.Minute))
	<-done
}

func copyWithIdle(dst net.Conn, src io.Reader, srcConn net.Conn, idle time.Duration) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		_ = srcConn.SetReadDeadline(time.Now().Add(idle))
		nr, rerr := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if werr != nil {
				return total, werr
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

// peekInitial waits for the client's first bytes without consuming them,
// reading a full TLS ClientHello record (up to sniffBytes) when present so
// large post-quantum hellos are not truncated before SNI parsing.
func peekInitial(reader *bufio.Reader) ([]byte, error) {
	first, err := reader.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] == 0x16 {
		if header, err := reader.Peek(5); err == nil {
			want := 5 + int(binary.BigEndian.Uint16(header[3:5]))
			if want > sniffBytes {
				want = sniffBytes
			}
			if full, err := reader.Peek(want); err == nil {
				return full, nil
			}
		}
	}
	return reader.Peek(reader.Buffered())
}

// originalDestination reads where a redirected connection was going.
func originalDestination(connection *net.TCPConn) (netip.AddrPort, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var address [16]byte // struct sockaddr_in
	var callErr error
	var size uint32
	err = raw.Control(func(fd uintptr) {
		size = uint32(len(address))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&address[0])), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 {
			callErr = errno
		}
	})
	if err == nil {
		err = callErr
	}
	if err != nil {
		return netip.AddrPort{}, err
	}
	if size < 8 {
		return netip.AddrPort{}, syscall.EINVAL
	}
	port := binary.BigEndian.Uint16(address[2:4])
	ip := netip.AddrFrom4([4]byte{address[4], address[5], address[6], address[7]})
	if port == 0 || ip.IsUnspecified() || ip.IsLoopback() {
		return netip.AddrPort{}, syscall.EINVAL
	}
	return netip.AddrPortFrom(ip, port), nil
}
