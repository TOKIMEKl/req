package req

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// R2: a custom TLS handshake (SetTLSHandshake / TLSHandshakeContext) may
// return connections that are not *crypto/tls.Conn, typically a raw
// *utls.UConn. They must work over HTTP/1.1 and HTTP/2 (with or without an
// explicit connection state), and anything unusable must be reported as an
// error, never a panic.

func newProtoServer(t *testing.T, h2 bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto)
	}))
	srv.EnableHTTP2 = h2
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// utlsStateOf converts a uTLS connection state the way callers typically do.
func utlsStateOf(uc *utls.UConn) *tls.ConnectionState {
	cs := uc.ConnectionState()
	return &tls.ConnectionState{
		Version:            cs.Version,
		HandshakeComplete:  cs.HandshakeComplete,
		CipherSuite:        cs.CipherSuite,
		NegotiatedProtocol: cs.NegotiatedProtocol,
		ServerName:         cs.ServerName,
		PeerCertificates:   cs.PeerCertificates,
	}
}

// rawUTLSHandshake returns the *utls.UConn itself. If withState is false it
// returns a nil connection state and leaves it to the transport to find out.
func rawUTLSHandshake(withState bool) func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
	return func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
		uc := utls.UClient(plainConn, &utls.Config{ServerName: addr, InsecureSkipVerify: true}, utls.HelloChrome_Auto)
		if err := uc.HandshakeContext(ctx); err != nil {
			return nil, nil, err
		}
		if !withState {
			return uc, nil, nil
		}
		return uc, utlsStateOf(uc), nil
	}
}

func customDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func TestCustomTLSHandshakeReturnsUTLSConn(t *testing.T) {
	h2srv := newProtoServer(t, true)
	h1srv := newProtoServer(t, false)
	cases := []struct {
		name      string
		srv       *httptest.Server
		withState bool
		forceH2   bool
		wantProto string
	}{
		{"h2/state", h2srv, true, false, "HTTP/2.0"},
		{"h2/nil-state", h2srv, false, false, "HTTP/2.0"},
		{"h2/forced/state", h2srv, true, true, "HTTP/2.0"},
		{"h2/forced/nil-state", h2srv, false, true, "HTTP/2.0"},
		{"h1/state", h1srv, true, false, "HTTP/1.1"},
		{"h1/nil-state", h1srv, false, false, "HTTP/1.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := C().SetTimeout(10 * time.Second).EnableTraceAll().
				SetDial(customDial).
				SetTLSHandshake(rawUTLSHandshake(tc.withState))
			if tc.forceH2 {
				c.EnableForceHTTP2()
			}
			for i := 0; i < 2; i++ {
				resp, err := c.R().Get(tc.srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.Proto != tc.wantProto || resp.String() != tc.wantProto {
					t.Fatalf("request %d: proto %s, server saw %q, want %s", i, resp.Proto, resp.String(), tc.wantProto)
				}
				st := resp.TLS
				if st == nil {
					t.Fatalf("request %d: response has no TLS state", i)
				}
				wantALPN := "h2"
				if tc.wantProto == "HTTP/1.1" {
					wantALPN = "http/1.1"
				}
				if st.NegotiatedProtocol != wantALPN || !st.HandshakeComplete || len(st.PeerCertificates) == 0 {
					t.Fatalf("request %d: unexpected TLS state: alpn=%q complete=%v certs=%d",
						i, st.NegotiatedProtocol, st.HandshakeComplete, len(st.PeerCertificates))
				}
			}
		})
	}
}

func TestCustomTLSHandshakeTypeMismatch(t *testing.T) {
	srv := newProtoServer(t, true)
	cases := map[string]func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error){
		// A plain TCP connection is not a TLS connection.
		"plain-conn": func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
			return plainConn, nil, nil
		},
		// Nothing at all.
		"nil-conn": func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
			return nil, nil, nil
		},
	}
	for name, hs := range cases {
		t.Run(name, func(t *testing.T) {
			c := C().SetTimeout(5 * time.Second).EnableTraceAll().SetTLSHandshake(hs)
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("panic: %v", r)
					}
				}()
				_, err = c.R().Get(srv.URL)
			}()
			if err == nil || !strings.Contains(err.Error(), "TLS handshake") {
				t.Fatalf("got %v, want an error about the TLS handshake result", err)
			}
		})
	}
}

type closeRecorder struct {
	net.Conn
	closed *atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// A handshake function that ignores its context and returns after
// TLSHandshakeTimeout must not race with the transport giving up on it, and
// the connection it returns late must be closed.
func TestCustomTLSHandshakeLateResult(t *testing.T) {
	srv := newProtoServer(t, true)
	var closed atomic.Bool
	c := C().SetTimeout(5 * time.Second).EnableTraceAll().
		SetTLSHandshakeTimeout(50 * time.Millisecond).
		SetTLSHandshake(func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
			time.Sleep(200 * time.Millisecond)
			return &closeRecorder{Conn: plainConn, closed: &closed}, &tls.ConnectionState{HandshakeComplete: true}, nil
		})
	start := time.Now()
	_, err := c.R().Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "TLS handshake timeout") {
		t.Fatalf("got %v, want a TLS handshake timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("timeout of 50ms reported after %v", elapsed)
	}
	waitFor(t, 2*time.Second, "the late connection to be closed", closed.Load)
}

// A custom TLS dialer may return a uTLS connection, even one that has not
// done its handshake yet.
func TestCustomDialTLSReturnsUTLSConn(t *testing.T) {
	srv := newProtoServer(t, true)
	c := C().SetTimeout(10 * time.Second).SetDialTLS(func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := customDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		return utls.UClient(raw, &utls.Config{ServerName: host, InsecureSkipVerify: true}, utls.HelloChrome_Auto), nil
	})
	for i := 0; i < 2; i++ {
		resp, err := c.R().Get(srv.URL)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if resp.Proto != "HTTP/2.0" || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
			t.Fatalf("request %d: proto %s, TLS %v", i, resp.Proto, resp.TLS != nil)
		}
	}
}
