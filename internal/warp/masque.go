package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"

	"flowcloud-openwrt/internal/netx"
)

const (
	masqueAPIVersion    = "v0a4471"
	masqueClientVersion = "a-6.35-4471"
	masqueUserAgent     = "WARP for Android"
	masqueConnectURI    = "https://cloudflareaccess.com"
	masqueDefaultSNI    = "speed.cloudflare.com"
	masqueKeepalive     = 25 * time.Second
	masqueIdleTimeout   = 90 * time.Second
	masqueDialTimeout   = 5 * time.Second
	masqueMTU           = 1240
	masqueCertLifetime  = 24 * time.Hour

	masqueRoundH3 = 8
	masqueRoundH2 = 6
)

var (
	masqueH3Hosts = []string{"162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"}
	masqueH2Pools = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.0/24"),
		netip.MustParsePrefix("162.159.199.0/24"),
	}
	masquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}
)

// MasqueConfig is the enrolled Cloudflare MASQUE (CONNECT-IP) device stored
// alongside the WireGuard WARP account.
type MasqueConfig struct {
	ID            string `json:"id"`
	Token         string `json:"token"`
	PrivateKey    string `json:"private_key"`     // base64 PKCS#8 or SEC 1 P-256 key
	PeerPublicKey string `json:"peer_public_key"` // PEM
	AddressV4     string `json:"address_v4"`
	AddressV6     string `json:"address_v6,omitempty"`
}

func (m *MasqueConfig) Available() bool {
	return m != nil && strings.TrimSpace(m.PrivateKey) != "" &&
		strings.TrimSpace(m.PeerPublicKey) != "" &&
		strings.TrimSpace(m.AddressV4) != ""
}

func (m *MasqueConfig) LocalAddressV4() (netip.Addr, error) {
	if m == nil {
		return netip.Addr{}, errors.New("MASQUE config missing")
	}
	value := strings.TrimSpace(m.AddressV4)
	if before, _, found := strings.Cut(value, "/"); found {
		value = before
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, errors.New("MASQUE device has no IPv4 interface address")
	}
	return addr, nil
}

// MasqueCandidate is one H3 or H2 MASQUE endpoint to try.
type MasqueCandidate struct {
	Endpoint  string
	Transport string // "masque-h3" | "masque-h2"
}

// MasqueCandidates returns a shuffled round of H3 endpoints followed by H2
// endpoints (excluding .1 on H2, which serves standard HTTPS certs).
func MasqueCandidates(rng *mrand.Rand) []MasqueCandidate {
	if rng == nil {
		rng = newRand()
	}
	var out []MasqueCandidate
	seen := map[string]bool{}
	add := func(endpoint, transport string) bool {
		key := transport + "|" + endpoint
		if seen[key] {
			return false
		}
		seen[key] = true
		out = append(out, MasqueCandidate{Endpoint: endpoint, Transport: transport})
		return true
	}
	h3 := make([]string, 0, len(masqueH3Hosts)*len(masquePorts))
	for _, host := range masqueH3Hosts {
		for _, port := range masquePorts {
			h3 = append(h3, net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
	rng.Shuffle(len(h3), func(i, j int) { h3[i], h3[j] = h3[j], h3[i] })
	for i := 0; i < len(h3) && i < masqueRoundH3; i++ {
		add(h3[i], "masque-h3")
	}
	added := 0
	for attempts := 0; added < masqueRoundH2 && attempts < masqueRoundH2*8; attempts++ {
		prefix := masqueH2Pools[rng.Intn(len(masqueH2Pools))]
		base := prefix.Masked().Addr().As4()
		base[3] = byte(randRange(rng, 2, 254))
		port := 443
		if rng.Intn(3) == 0 {
			port = masquePorts[rng.Intn(len(masquePorts))]
		}
		if add(net.JoinHostPort(netip.AddrFrom4(base).String(), strconv.Itoa(port)), "masque-h2") {
			added++
		}
	}
	return out
}

// RegisterMasque enrolls a new P-256 MASQUE device with Cloudflare.
func RegisterMasque(ctx context.Context) (*MasqueConfig, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	dummyKey := randomBytes(32)
	serial := randomBytes(8)
	enrolPayload, err := json.Marshal(map[string]any{
		"key":           base64.StdEncoding.EncodeToString(dummyKey),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": base64.StdEncoding.EncodeToString(serial),
		"os_version":    "10",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	})
	if err != nil {
		return nil, err
	}
	patchPayload, err := json.Marshal(map[string]any{
		"key":         base64.StdEncoding.EncodeToString(pubDER),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
		"name":        "flowcloud",
	})
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, host := range APIHosts {
		cfg, err := registerMasqueAt(ctx, host, enrolPayload, patchPayload, privDER)
		if err == nil {
			return cfg, nil
		}
		lastErr = fmt.Errorf("%s: %w", host, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func registerMasqueAt(ctx context.Context, host string, enrolPayload, patchPayload, privDER []byte) (*MasqueConfig, error) {
	addresses, err := resolveIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	client := apiClient(host, addresses)
	defer client.CloseIdleConnections()
	baseURL := "https://" + host + "/" + masqueAPIVersion + "/reg"

	var first registrationResponse
	if err := masqueAPICall(ctx, client, http.MethodPost, baseURL, "", enrolPayload, &first); err != nil {
		return nil, err
	}
	if first.ID == "" || first.Token == "" {
		return nil, errors.New("MASQUE registration returned no id or token")
	}
	var enrolled registrationResponse
	if err := masqueAPICall(ctx, client, http.MethodPatch, baseURL+"/"+first.ID, first.Token, patchPayload, &enrolled); err != nil {
		return nil, err
	}
	if len(enrolled.Config.Peers) == 0 {
		return nil, errors.New("MASQUE enrollment returned no peer")
	}
	cfg := &MasqueConfig{
		ID:            first.ID,
		Token:         first.Token,
		PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
		PeerPublicKey: enrolled.Config.Peers[0].PublicKey,
		AddressV4:     enrolled.Config.Interface.Addresses.V4,
		AddressV6:     enrolled.Config.Interface.Addresses.V6,
	}
	if _, err := cfg.LocalAddressV4(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// RefreshMasquePeerKey refreshes the stored MASQUE peer SPKI key and IP
// addresses via GET /v0a4471/reg/<id>.
func RefreshMasquePeerKey(ctx context.Context, existing *MasqueConfig) (*MasqueConfig, bool, error) {
	if existing == nil || existing.ID == "" || existing.Token == "" {
		return existing, false, nil
	}
	var lastErr error
	for _, host := range APIHosts {
		addresses, err := resolveIPv4(ctx, host)
		if err != nil {
			lastErr = err
			continue
		}
		client := apiClient(host, addresses)
		var resp registrationResponse
		err = masqueAPICall(ctx, client, http.MethodGet, "https://"+host+"/"+masqueAPIVersion+"/reg/"+existing.ID, existing.Token, nil, &resp)
		client.CloseIdleConnections()
		if err != nil {
			lastErr = err
			continue
		}
		if len(resp.Config.Peers) == 0 {
			lastErr = errors.New("MASQUE refresh returned no peers")
			continue
		}
		updated := *existing
		updated.PeerPublicKey = resp.Config.Peers[0].PublicKey
		if resp.Config.Interface.Addresses.V4 != "" {
			updated.AddressV4 = resp.Config.Interface.Addresses.V4
		}
		if resp.Config.Interface.Addresses.V6 != "" {
			updated.AddressV6 = resp.Config.Interface.Addresses.V6
		}
		return &updated, updated != *existing, nil
	}
	return existing, false, lastErr
}

func masqueAPICall(ctx context.Context, client *http.Client, method, url, token string, payload []byte, out any) error {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", masqueUserAgent)
	req.Header.Set("CF-Client-Version", masqueClientVersion)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// MasqueSession holds an open CONNECT-IP stream and its underlying transport.
type MasqueSession struct {
	IPConn  *connectip.Conn
	closer  func()
}

func (s *MasqueSession) Close() {
	if s != nil && s.closer != nil {
		s.closer()
	}
}

// DialMasque connects to a MASQUE H3 or H2 endpoint using sockets marked with fwmark.
// The returned session outlives dialCtx; call Close() to tear down the tunnel.
func DialMasque(ctx context.Context, cfg *MasqueConfig, candidate MasqueCandidate, fwmark uint32) (*MasqueSession, error) {
	if !cfg.Available() {
		return nil, errors.New("MASQUE device is not registered")
	}
	dialCtx, cancelDial := context.WithCancel(context.Background())
	timer := time.AfterFunc(masqueDialTimeout, cancelDial)
	stopParent := context.AfterFunc(ctx, cancelDial)

	var session *MasqueSession
	var err error
	if candidate.Transport == "masque-h2" {
		session, err = dialMasqueH2(dialCtx, cfg, candidate.Endpoint, fwmark)
	} else {
		session, err = dialMasqueH3(dialCtx, cfg, candidate.Endpoint, fwmark)
	}
	inTime := timer.Stop()
	parentAlive := stopParent()
	if err != nil || !inTime || !parentAlive {
		cancelDial()
		session.Close()
		if err == nil {
			err = errors.New("MASQUE dial timed out")
		}
		return nil, fmt.Errorf("MASQUE %s %s: %w", candidate.Transport, candidate.Endpoint, err)
	}
	origClose := session.closer
	session.closer = func() {
		cancelDial()
		if origClose != nil {
			origClose()
		}
	}
	return session, nil
}

func dialMasqueH3(ctx context.Context, cfg *MasqueConfig, endpoint string, fwmark uint32) (*MasqueSession, error) {
	remote, err := net.ResolveUDPAddr("udp4", endpoint)
	if err != nil {
		return nil, err
	}
	priv, peerKey, cert, err := cfg.clientCertAndKeys()
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		Certificates:          []tls.Certificate{{Certificate: cert, PrivateKey: priv}},
		ServerName:            masqueDefaultSNI,
		NextProtos:            []string{http3.NextProtoH3},
		InsecureSkipVerify:    true, // Mandatory SPKI pin checked below; SNI never matches IP.
		VerifyPeerCertificate: verifyMasquePeerCert(peerKey),
	}
	lc := netx.MarkedListenConfig(fwmark)
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("unexpected non-UDP packet conn")
	}
	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}
	qconn, err := qtr.Dial(ctx, remote, tlsConfig, &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      masqueKeepalive,
		HandshakeIdleTimeout: masqueDialTimeout,
		MaxIdleTimeout:       masqueIdleTimeout,
		InitialPacketSize:    masqueMTU,
	})
	if err != nil {
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	tr := &http3.Transport{
		EnableDatagrams:    true,
		AdditionalSettings: map[uint64]uint64{0x276: 1},
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(qconn)
	template := uritemplate.MustNew(masqueConnectURI)
	ipConn, _, err := connectip.Dial(ctx, hconn, template, "cf-connect-ip", http.Header{"User-Agent": []string{""}}, true)
	if err != nil {
		_ = tr.Close()
		_ = qconn.CloseWithError(0, "connect-ip dial failed")
		_ = qtr.Close()
		_ = udpConn.Close()
		return nil, err
	}
	return &MasqueSession{
		IPConn: ipConn,
		closer: func() {
			_ = ipConn.Close()
			_ = tr.Close()
			_ = qconn.CloseWithError(0, "closed")
			_ = qtr.Close()
			_ = udpConn.Close()
		},
	}, nil
}

func dialMasqueH2(ctx context.Context, cfg *MasqueConfig, endpoint string, fwmark uint32) (*MasqueSession, error) {
	priv, peerKey, cert, err := cfg.clientCertAndKeys()
	if err != nil {
		return nil, err
	}
	dialer := netx.MarkedDialer(fwmark, masqueDialTimeout)
	h2Tr := &http2.Transport{
		AllowHTTP:        false,
		ReadIdleTimeout:  5 * time.Second,
		PingTimeout:      5 * time.Second,
		MaxReadFrameSize: 1 << 20,
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			rawConn, err := dialer.DialContext(dialCtx, "tcp4", endpoint)
			if err != nil {
				return nil, err
			}
			uConfig := &utls.Config{
				Certificates:          []utls.Certificate{{Certificate: cert, PrivateKey: priv}},
				ServerName:            masqueDefaultSNI,
				NextProtos:            []string{"h2"},
				InsecureSkipVerify:    true, // Mandatory SPKI pin checked below.
				VerifyPeerCertificate: verifyMasquePeerCert(peerKey),
			}
			spec, specErr := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
			var uConn *utls.UConn
			if specErr == nil {
				for _, ext := range spec.Extensions {
					if alpn, ok := ext.(*utls.ALPNExtension); ok {
						alpn.AlpnProtocols = []string{"h2"}
					}
				}
				uConn = utls.UClient(rawConn, uConfig, utls.HelloCustom)
				if err := uConn.ApplyPreset(&spec); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
			} else {
				uConn = utls.UClient(rawConn, uConfig, utls.HelloChrome_Auto)
			}
			if err := uConn.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return uConn, nil
		},
	}
	h2Client := &http.Client{Transport: h2Tr}
	template := uritemplate.MustNew(masqueConnectURI)
	headers := http.Header{
		"User-Agent":       []string{""},
		"cf-connect-proto": []string{"cf-connect-ip"},
		"pq-enabled":       []string{"false"},
	}
	ipConn, _, err := connectip.DialH2(ctx, h2Client, template, headers)
	if err != nil {
		h2Tr.CloseIdleConnections()
		return nil, err
	}
	return &MasqueSession{
		IPConn: ipConn,
		closer: func() {
			_ = ipConn.Close()
			h2Tr.CloseIdleConnections()
		},
	}, nil
}

func (m *MasqueConfig) clientCertAndKeys() (*ecdsa.PrivateKey, *ecdsa.PublicKey, [][]byte, error) {
	priv, err := parseMasquePrivateKey(m.PrivateKey)
	if err != nil {
		return nil, nil, nil, err
	}
	peerKey, err := parseMasquePeerKey(m.PeerPublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(masqueCertLifetime),
	}, &x509.Certificate{}, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("MASQUE client certificate: %w", err)
	}
	return priv, peerKey, [][]byte{certificate}, nil
}

func parseMasquePrivateKey(value string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return nil, fmt.Errorf("MASQUE private key: %w", err)
	}
	if key, sec1Err := x509.ParseECPrivateKey(der); sec1Err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("MASQUE private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("MASQUE private key is not ECDSA")
	}
	return key, nil
}

func parseMasquePeerKey(value string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return nil, errors.New("MASQUE peer public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("MASQUE peer public key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("MASQUE peer public key is not ECDSA")
	}
	return key, nil
}

func verifyMasquePeerCert(peerKey *ecdsa.PublicKey) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("MASQUE server presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		ecdsaPub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return x509.ErrUnsupportedAlgorithm
		}
		if !ecdsaPub.Equal(peerKey) {
			return x509.CertificateInvalidError{
				Cert:   cert,
				Reason: x509.IncompatibleUsage,
				Detail: "MASQUE server public key mismatch",
			}
		}
		return nil
	}
}
