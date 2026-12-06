// Package tlsutil adapts the results of custom TLS handshakes (crypto/tls,
// uTLS or anything else implementing net.Conn) to what the transports need.
package tlsutil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http/httptrace"
	"time"

	reqtls "github.com/imroc/req/v3/pkg/tls"
	utls "github.com/refraction-networking/utls"
)

type stdStater interface {
	ConnectionState() tls.ConnectionState
}

type utlsStater interface {
	ConnectionState() utls.ConnectionState
}

type handshaker interface {
	HandshakeContext(context.Context) error
}

// ConnectionState returns the TLS connection state of c, if c exposes one
// either the crypto/tls way or the uTLS way.
func ConnectionState(c net.Conn) (tls.ConnectionState, bool) {
	switch cc := c.(type) {
	case stdStater:
		return cc.ConnectionState(), true
	case utlsStater:
		return FromUTLS(cc.ConnectionState()), true
	}
	return tls.ConnectionState{}, false
}

// FromUTLS converts a uTLS connection state to a crypto/tls one.
func FromUTLS(cs utls.ConnectionState) tls.ConnectionState {
	return tls.ConnectionState{
		Version:                     cs.Version,
		HandshakeComplete:           cs.HandshakeComplete,
		DidResume:                   cs.DidResume,
		CipherSuite:                 cs.CipherSuite,
		NegotiatedProtocol:          cs.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  cs.NegotiatedProtocolIsMutual,
		ServerName:                  cs.ServerName,
		PeerCertificates:            cs.PeerCertificates,
		VerifiedChains:              cs.VerifiedChains,
		SignedCertificateTimestamps: cs.SignedCertificateTimestamps,
		OCSPResponse:                cs.OCSPResponse,
		TLSUnique:                   cs.TLSUnique,
		ECHAccepted:                 cs.ECHAccepted,
	}
}

// Conn is a connection whose TLS handshake is complete but which does not
// implement reqtls.Conn itself (e.g. *utls.UConn). It reports the state
// captured after the handshake.
type Conn struct {
	net.Conn
	state tls.ConnectionState
}

var _ reqtls.Conn = (*Conn)(nil)

// ConnectionState implements reqtls.Conn.
func (c *Conn) ConnectionState() tls.ConnectionState { return c.state }

// Handshake implements reqtls.Conn; the handshake is already done.
func (c *Conn) Handshake() error { return nil }

// HandshakeContext implements reqtls.Conn; the handshake is already done.
func (c *Conn) HandshakeContext(context.Context) error { return nil }

// NetConn returns the underlying transport connection when the wrapped
// connection exposes it (crypto/tls and uTLS do), so that it can be closed
// forcefully when a graceful TLS close hangs.
func (c *Conn) NetConn() net.Conn {
	if nc, ok := c.Conn.(interface{ NetConn() net.Conn }); ok {
		return nc.NetConn()
	}
	return c.Conn
}

// Normalize validates the result of a custom TLS handshake and returns a
// connection implementing reqtls.Conn and its connection state. state may be
// nil if conn exposes its own state (crypto/tls or uTLS style); if conn
// exposes one but has not completed its handshake yet, the handshake is run
// here. Results that cannot be used are reported as errors.
func Normalize(ctx context.Context, conn net.Conn, state *tls.ConnectionState) (reqtls.Conn, *tls.ConnectionState, error) {
	if conn == nil {
		return nil, nil, errors.New("req: custom TLS handshake returned a nil connection")
	}
	var st tls.ConnectionState
	if state != nil {
		st = *state
	} else {
		s, ok := ConnectionState(conn)
		if !ok {
			return nil, nil, fmt.Errorf("req: custom TLS handshake returned a %T without TLS connection state; return a non-nil *tls.ConnectionState or a connection with a ConnectionState method", conn)
		}
		if !s.HandshakeComplete {
			h, ok := conn.(handshaker)
			if !ok {
				return nil, nil, fmt.Errorf("req: custom TLS handshake returned a %T whose TLS handshake is not complete", conn)
			}
			if err := h.HandshakeContext(ctx); err != nil {
				return nil, nil, err
			}
			s, _ = ConnectionState(conn)
		}
		st = s
	}
	if st.NegotiatedProtocol != "" {
		// Deprecated and always true in crypto/tls. Hand-made states often
		// leave it unset, which would hide the negotiated protocol (h2).
		st.NegotiatedProtocolIsMutual = true
	}
	if rc, ok := conn.(reqtls.Conn); ok {
		return rc, &st, nil
	}
	return &Conn{Conn: conn, state: st}, &st, nil
}

// HandshakeFunc is the signature of a custom TLS handshake, see
// transport.Options.TLSHandshakeContext.
type HandshakeFunc func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error)

// Handshake runs hs on plainConn and normalizes its result. It is bounded by
// ctx and, if timeout is not zero, by timeout (reported as timeoutErr). If hs
// does not return in time, plainConn is closed to interrupt it, and a
// connection it returns late is closed too: nothing keeps running with a
// reference to the caller's state. On error plainConn is closed.
func Handshake(ctx context.Context, trace *httptrace.ClientTrace, timeout time.Duration, timeoutErr error,
	hs HandshakeFunc, addr string, plainConn net.Conn) (reqtls.Conn, *tls.ConnectionState, error) {
	hsCtx, cancel := context.WithCancel(ctx)
	if timeout != 0 {
		cancel()
		hsCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	type result struct {
		conn  net.Conn
		state *tls.ConnectionState
		err   error
	}
	resc := make(chan result, 1)
	if trace != nil && trace.TLSHandshakeStart != nil {
		trace.TLSHandshakeStart()
	}
	done := func(state *tls.ConnectionState, err error) {
		if trace != nil && trace.TLSHandshakeDone != nil {
			if state == nil {
				state = &tls.ConnectionState{}
			}
			trace.TLSHandshakeDone(*state, err)
		}
	}
	go func() {
		conn, state, err := hs(hsCtx, addr, plainConn)
		resc <- result{conn, state, err}
	}()

	var r result
	select {
	case r = <-resc:
	case <-hsCtx.Done():
		plainConn.Close()
		go func() {
			if r := <-resc; r.err == nil && r.conn != nil {
				r.conn.Close()
			}
		}()
		err := context.Cause(ctx)
		if err == nil {
			err = timeoutErr
		}
		done(nil, err)
		return nil, nil, err
	}

	if r.err == nil {
		var conn reqtls.Conn
		var state *tls.ConnectionState
		conn, state, r.err = Normalize(hsCtx, r.conn, r.state)
		if r.err == nil {
			done(state, nil)
			return conn, state, nil
		}
	}
	if r.conn != nil {
		r.conn.Close()
	}
	plainConn.Close()
	done(nil, r.err)
	return nil, nil, r.err
}

// HandshakeDialed completes the handshake of a connection returned by a
// custom TLS dialer, if it is a TLS connection (crypto/tls or uTLS style).
// ok is false for connections that do not look like TLS connections; they
// are returned unchanged.
func HandshakeDialed(ctx context.Context, conn net.Conn) (_ reqtls.Conn, _ *tls.ConnectionState, ok bool, err error) {
	if _, isTLS := ConnectionState(conn); !isTLS {
		return nil, nil, false, nil
	}
	if h, isHandshaker := conn.(handshaker); isHandshaker {
		if err := h.HandshakeContext(ctx); err != nil {
			return nil, nil, true, err
		}
	}
	rc, st, err := Normalize(ctx, conn, nil)
	return rc, st, true, err
}
