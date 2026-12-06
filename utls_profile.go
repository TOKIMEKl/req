package req

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"

	utls "github.com/refraction-networking/utls"

	"github.com/imroc/req/v3/internal/tlsutil"
)

// UTLSProfile describes a TLS client to impersonate with uTLS
// (https://github.com/refraction-networking/utls), see NewUTLSHandshake and
// Transport.SetUTLSProfile.
type UTLSProfile struct {
	// ClientHelloID selects one of uTLS's ClientHellos, e.g.
	// utls.HelloChrome_120. Ignored if ClientHelloSpec is set.
	ClientHelloID utls.ClientHelloID

	// ClientHelloSpec, if set, returns the ClientHello to send. It is called
	// for every handshake and must return a new spec each time (specs hold
	// per-connection state).
	ClientHelloSpec func() (*utls.ClientHelloSpec, error)

	// SessionCache caches TLS sessions for resumption. If nil, a cache that
	// belongs to the handshake function is created, so different profiles
	// never share sessions. In both cases sessions are partitioned by proxy:
	// a session established through one proxy (or directly) is never
	// resumed through another, which would let the server link the two.
	SessionCache utls.ClientSessionCache

	// DisableSessionResumption disables TLS session resumption.
	DisableSessionResumption bool
}

// tlsDialInfoKey is the context key under which dialConn passes tlsDialInfo
// to TLS handshake functions.
type tlsDialInfoKey struct{}

type tlsDialInfo struct {
	tlsConfig *tls.Config // the dialing Transport's TLSClientConfig
	partition string      // the proxy, "" for direct connections
	onlyH1    bool        // the connection must not negotiate HTTP/2
}

func withTLSDialInfo(ctx context.Context, t *Transport, cm connectMethod) context.Context {
	return context.WithValue(ctx, tlsDialInfoKey{}, tlsDialInfo{
		tlsConfig: t.TLSClientConfig,
		partition: cm.key().proxy,
		onlyH1:    cm.onlyH1,
	})
}

// NewUTLSHandshake returns a TLS handshake function for
// Transport.SetTLSHandshake (or Client.SetTLSHandshake) that performs the
// handshake with uTLS as described by p.
//
// Everything that is not part of the fingerprint comes from the dialing
// Transport's TLSClientConfig, read at each handshake:
//   - RootCAs, InsecureSkipVerify and VerifyPeerCertificate control the
//     verification of the server certificate; Certificates are offered as
//     client certificates.
//   - ServerName is the SNI and the name the certificate is verified
//     against; it defaults to the host being dialed.
//   - NextProtos restricts the ALPN protocols offered: the profile's ALPN
//     extension keeps its order but only lists protocols that are in
//     NextProtos (e.g. NextProtos = ["h2"] offers h2 only). If none of them
//     are, NextProtos is offered as is; if NextProtos is empty, the
//     profile's list is kept. Requests that must use HTTP/1.1 (e.g.
//     WebSocket upgrades) only offer "http/1.1".
//   - MinVersion, MaxVersion, KeyLogWriter, Time and Rand.
func NewUTLSHandshake(p UTLSProfile) func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
	cache := p.SessionCache
	if cache == nil && !p.DisableSessionResumption {
		cache = utls.NewLRUClientSessionCache(0)
	}
	return func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
		info, _ := ctx.Value(tlsDialInfoKey{}).(tlsDialInfo)
		cfg := info.tlsConfig
		if cfg == nil {
			cfg = &tls.Config{}
		}
		serverName := cfg.ServerName
		if serverName == "" {
			serverName = addr
		}
		nextProtos := cfg.NextProtos
		if info.onlyH1 {
			nextProtos = []string{"http/1.1"}
		}
		ucfg := &utls.Config{
			ServerName:                         serverName,
			RootCAs:                            cfg.RootCAs,
			InsecureSkipVerify:                 cfg.InsecureSkipVerify,
			VerifyPeerCertificate:              cfg.VerifyPeerCertificate,
			NextProtos:                         nextProtos,
			MinVersion:                         cfg.MinVersion,
			MaxVersion:                         cfg.MaxVersion,
			KeyLogWriter:                       cfg.KeyLogWriter,
			Time:                               cfg.Time,
			Rand:                               cfg.Rand,
			SessionTicketsDisabled:             cfg.SessionTicketsDisabled || p.DisableSessionResumption,
			PreferSkipResumptionOnNilExtension: true,
			// Profiles with a pre_shared_key extension omit it when there
			// is no session to resume, as browsers do (instead of failing).
			OmitEmptyPsk: true,
		}
		for _, c := range cfg.Certificates {
			ucfg.Certificates = append(ucfg.Certificates, utls.Certificate{
				Certificate:                 c.Certificate,
				PrivateKey:                  c.PrivateKey,
				OCSPStaple:                  c.OCSPStaple,
				SignedCertificateTimestamps: c.SignedCertificateTimestamps,
				Leaf:                        c.Leaf,
			})
		}
		if cache != nil && !ucfg.SessionTicketsDisabled {
			ucfg.ClientSessionCache = partitionedSessionCache{cache: cache, partition: info.partition}
		}
		uc, err := newProfileUConn(p, plainConn, ucfg, nextProtos)
		if err != nil {
			return nil, nil, err
		}
		if err := uc.HandshakeContext(ctx); err != nil {
			return nil, nil, err
		}
		st := tlsutil.FromUTLS(uc.ConnectionState())
		return uc, &st, nil
	}
}

func newProfileUConn(p UTLSProfile, conn net.Conn, cfg *utls.Config, nextProtos []string) (*utls.UConn, error) {
	var spec *utls.ClientHelloSpec
	switch {
	case p.ClientHelloSpec != nil:
		s, err := p.ClientHelloSpec()
		if err != nil {
			return nil, err
		}
		if s == nil {
			return nil, errors.New("req: UTLSProfile.ClientHelloSpec returned a nil spec")
		}
		spec = s
	case p.ClientHelloID.Client == "":
		return nil, errors.New("req: UTLSProfile needs a ClientHelloID or a ClientHelloSpec")
	case p.ClientHelloID == utls.HelloGolang || strings.HasPrefix(p.ClientHelloID.Client, "Randomized"):
		// These build their ClientHello from the configuration,
		// including ALPN (cfg.NextProtos).
		return utls.UClient(conn, cfg, p.ClientHelloID), nil
	default:
		s, err := utls.UTLSIdToSpec(p.ClientHelloID)
		if err != nil {
			return nil, err
		}
		spec = &s
	}
	restrictSpecALPN(spec, nextProtos)
	// HelloCustom + ApplyPreset is how uTLS applies a spec; it is what a
	// ClientHelloID does internally, minus regenerating the spec (which
	// would drop the ALPN adjustment).
	uc := utls.UClient(conn, cfg, utls.HelloCustom)
	if err := uc.ApplyPreset(spec); err != nil {
		return nil, err
	}
	return uc, nil
}

// restrictSpecALPN restricts the protocols of the spec's ALPN extension to
// want, see NewUTLSHandshake.
func restrictSpecALPN(spec *utls.ClientHelloSpec, want []string) {
	if len(want) == 0 {
		return
	}
	for _, ext := range spec.Extensions {
		alpn, ok := ext.(*utls.ALPNExtension)
		if !ok {
			continue
		}
		var kept []string
		for _, proto := range alpn.AlpnProtocols {
			if slices.Contains(want, proto) {
				kept = append(kept, proto)
			}
		}
		if len(kept) == 0 {
			kept = append(kept, want...)
		}
		alpn.AlpnProtocols = kept
	}
}

// partitionedSessionCache keeps the sessions of each partition (proxy)
// apart in a shared cache.
type partitionedSessionCache struct {
	cache     utls.ClientSessionCache
	partition string
}

func (c partitionedSessionCache) Get(key string) (*utls.ClientSessionState, bool) {
	return c.cache.Get(c.partition + "\x00" + key)
}

func (c partitionedSessionCache) Put(key string, cs *utls.ClientSessionState) {
	c.cache.Put(c.partition+"\x00"+key, cs)
}

// SetUTLSProfile makes the Transport perform its TLS handshakes with uTLS as
// described by p (see NewUTLSHandshake): the fingerprint comes from p, and
// certificate verification, server name and ALPN from TLSClientConfig. It
// works through proxies, but not for HTTP/3.
func (t *Transport) SetUTLSProfile(p UTLSProfile) *Transport {
	t.TLSHandshakeContext = NewUTLSHandshake(p)
	return t
}

// SetUTLSProfile makes the client perform its TLS handshakes with uTLS as
// described by p, see Transport.SetUTLSProfile.
func (c *Client) SetUTLSProfile(p UTLSProfile) *Client {
	c.Transport.SetUTLSProfile(p)
	return c
}
