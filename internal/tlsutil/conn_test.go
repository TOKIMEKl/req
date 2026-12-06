package tlsutil

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	reqtls "github.com/imroc/req/v3/pkg/tls"
	utls "github.com/refraction-networking/utls"
)

type fakeUTLSConn struct {
	net.Conn
	state utls.ConnectionState
}

func (c *fakeUTLSConn) ConnectionState() utls.ConnectionState { return c.state }

func pipeConn(t *testing.T) net.Conn {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a
}

func TestNormalize(t *testing.T) {
	ctx := context.Background()

	if _, _, err := Normalize(ctx, nil, nil); err == nil {
		t.Fatal("nil conn: want error")
	}
	if _, _, err := Normalize(ctx, pipeConn(t), nil); err == nil || !strings.Contains(err.Error(), "without TLS connection state") {
		t.Fatalf("plain conn without state: got %v", err)
	}

	// Explicit state: protocol is kept and marked mutual; conn gets wrapped.
	conn, st, err := Normalize(ctx, pipeConn(t), &tls.ConnectionState{NegotiatedProtocol: "h2", HandshakeComplete: true})
	if err != nil || st.NegotiatedProtocol != "h2" || !st.NegotiatedProtocolIsMutual {
		t.Fatalf("explicit state: %v %+v", err, st)
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("wrapped conn does not report the state")
	}

	// uTLS style state is converted.
	uc := &fakeUTLSConn{Conn: pipeConn(t), state: utls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true, NegotiatedProtocol: "http/1.1", ServerName: "example.com",
	}}
	conn, st, err = Normalize(ctx, uc, nil)
	if err != nil || st.Version != tls.VersionTLS13 || st.ServerName != "example.com" || st.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("utls state: %v %+v", err, st)
	}
	if _, ok := conn.(*Conn); !ok {
		t.Fatalf("utls conn should be wrapped, got %T", conn)
	}

	// A uTLS style conn whose handshake did not complete and that cannot
	// complete it is rejected.
	uc.state.HandshakeComplete = false
	if _, _, err := Normalize(ctx, uc, nil); err == nil {
		t.Fatal("incomplete handshake: want error")
	}

	// A crypto/tls conn is passed through.
	tc := tls.Client(pipeConn(t), &tls.Config{})
	conn, _, err = Normalize(ctx, tc, &tls.ConnectionState{})
	if err != nil || conn != reqtls.Conn(tc) {
		t.Fatalf("crypto/tls conn: %v %T", err, conn)
	}
}

type closeTracker struct {
	net.Conn
	closed *atomic.Bool
}

func (c *closeTracker) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestHandshakeTimeoutClosesLateConn(t *testing.T) {
	plain := pipeConn(t)
	var lateClosed atomic.Bool
	release := make(chan struct{})
	hs := func(ctx context.Context, addr string, c net.Conn) (net.Conn, *tls.ConnectionState, error) {
		<-release // ignores ctx
		return &closeTracker{Conn: c, closed: &lateClosed}, &tls.ConnectionState{HandshakeComplete: true}, nil
	}
	timeoutErr := errors.New("timeout")
	_, _, err := Handshake(context.Background(), nil, 20*time.Millisecond, timeoutErr, hs, "x", plain)
	if err != timeoutErr {
		t.Fatalf("got %v, want the timeout error", err)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for !lateClosed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("late connection was not closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHandshakeCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	hs := func(ctx context.Context, addr string, c net.Conn) (net.Conn, *tls.ConnectionState, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	time.AfterFunc(20*time.Millisecond, cancel)
	_, _, err := Handshake(ctx, nil, 0, errors.New("timeout"), hs, "x", pipeConn(t))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}
