package req

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// R5: the proxy handshake (CONNECT or SOCKS) must follow the request
// context, and must have its own deadline even when the client has no
// timeout (SetTimeout(0)).

// hungTarget is an IP literal, so that no DNS lookup is involved and SOCKS4
// can carry it.
const hungTarget = "https://127.0.0.1:443/"

func doAsync(c *Client, ctx context.Context, url string) <-chan error {
	errc := make(chan error, 1)
	go func() {
		r := c.R()
		if ctx != nil {
			r.SetContext(ctx)
		}
		_, err := r.Get(url)
		errc <- err
	}()
	return errc
}

func TestProxyConnectFollowsRequestContext(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxyHTTPS, proxySOCKS5, proxySOCKS4} {
		t.Run(string(kind), func(t *testing.T) {
			p := newCountingProxy(t, kind)
			p.hang.Store(true) // accepts TCP, never answers the handshake
			c := C().EnableInsecureSkipVerify().SetTimeout(0).SetProxyURL(p.URL().String())

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(100*time.Millisecond, cancel)
			start := time.Now()
			select {
			case err := <-doAsync(c, ctx, hungTarget):
				elapsed := time.Since(start)
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v, want context.Canceled", err)
				}
				if elapsed > 300*time.Millisecond {
					t.Fatalf("request returned %v after start, want < 300ms (canceled at 100ms)", elapsed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("request did not return after its context was canceled")
			}

			// The abandoned handshake must not keep running in the
			// background holding the proxy connection.
			waitFor(t, 2*time.Second, "the client to drop its proxy connection", func() bool {
				return p.liveConns() == 0
			})
		})
	}
}

func TestProxyConnectDeadlineWithoutClientTimeout(t *testing.T) {
	var requested atomic.Int64
	old := testHookProxyConnectTimeout
	testHookProxyConnectTimeout = func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		requested.Store(int64(d))
		return context.WithTimeout(ctx, 200*time.Millisecond)
	}
	defer func() { testHookProxyConnectTimeout = old }()

	for _, kind := range []proxyKind{proxyHTTP, proxyHTTPS, proxySOCKS5, proxySOCKS4} {
		t.Run(string(kind), func(t *testing.T) {
			requested.Store(0)
			p := newCountingProxy(t, kind)
			p.hang.Store(true)
			c := C().EnableInsecureSkipVerify().SetTimeout(0).SetProxyURL(p.URL().String())
			select {
			case err := <-doAsync(c, nil, hungTarget):
				var ne net.Error
				if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &ne) && ne.Timeout()) {
					t.Fatalf("got %v, want a timeout", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("proxy handshake has no deadline when the client timeout is 0")
			}
			if d := time.Duration(requested.Load()); d < 30*time.Second {
				t.Fatalf("default proxy connect timeout is %v, want >= 30s", d)
			}
			waitFor(t, 2*time.Second, "the client to drop its proxy connection", func() bool {
				return p.liveConns() == 0
			})
		})
	}
}

// silentServer accepts TCP connections and never sends a byte. It reports
// how many accepted connections are still open (not closed by the client).
type silentServer struct {
	ln   net.Listener
	open atomic.Int32
}

func newSilentServer(t *testing.T) *silentServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &silentServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.open.Add(1)
			go func() {
				defer s.open.Add(-1)
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// Without a proxy, the TLS handshake (standard or custom) must also stop as
// soon as the request is canceled, and release the connection.
func TestTLSHandshakeFollowsRequestContext(t *testing.T) {
	for _, mode := range []string{"std", "custom"} {
		t.Run(mode, func(t *testing.T) {
			srv := newSilentServer(t)
			c := C().EnableInsecureSkipVerify().SetTimeout(0).SetTLSHandshakeTimeout(0)
			if mode == "custom" {
				c.SetTLSFingerprintChrome()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			time.AfterFunc(100*time.Millisecond, cancel)
			start := time.Now()
			select {
			case err := <-doAsync(c, ctx, "https://"+srv.ln.Addr().String()+"/"):
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("got %v, want context.Canceled", err)
				}
				if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
					t.Fatalf("request returned after %v, want < 300ms", elapsed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("request did not return after its context was canceled")
			}
			waitFor(t, 2*time.Second, "the client to close the half-open TLS connection", func() bool {
				return srv.open.Load() == 0
			})
		})
	}
}
