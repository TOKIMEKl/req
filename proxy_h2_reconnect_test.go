package req

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// R1: every connection must go through the configured proxy, including the
// connections that the HTTP/2 transport re-creates after a GOAWAY, a lost
// connection or a failed health check, and including forced HTTP/2,
// per-request proxies and cross-host redirects.

// h2EchoHandler answers with the remote address the server saw, so a test
// can tell which tunnel carried the request. If goaway is set, every
// response asks Go's HTTP/2 server to shut the connection down gracefully,
// i.e. to send GOAWAY.
func h2EchoHandler(t *testing.T, goaway bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "want HTTP/2, got "+r.Proto, http.StatusHTTPVersionNotSupported)
			return
		}
		if goaway {
			w.Header().Set("Connection", "close")
		}
		fmt.Fprint(w, r.RemoteAddr)
	})
}

func proxyClient(p *countingProxy) *Client {
	return C().EnableInsecureSkipVerify().SetProxyURL(p.URL().String()).SetTimeout(10 * time.Second)
}

func assertNoDirectConns(t *testing.T, srv *trackedServer, p *countingProxy) {
	t.Helper()
	if direct := srv.directConns(p); len(direct) != 0 {
		_, tunnels := p.stats()
		t.Fatalf("%d connection(s) reached the server without the proxy: %v (server accepted %d, proxy tunnels %d)",
			len(direct), direct, len(srv.ln.accepted()), tunnels)
	}
}

func TestProxyH2ReconnectAfterGoAway(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxyHTTPS, proxySOCKS5, proxySOCKS4} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newTrackedServer(t, h2EchoHandler(t, true), true, true)
			p := newCountingProxy(t, kind)
			c := proxyClient(p)

			// Sequential: every response carries a GOAWAY, so each request
			// needs a fresh connection.
			for i := 0; i < 5; i++ {
				resp, err := c.R().Get(srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.StatusCode != http.StatusOK || resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: status %d proto %s body %q", i, resp.StatusCode, resp.Proto, resp.String())
				}
			}

			// Concurrent: streams above the GOAWAY's last stream ID are
			// refused and must be retried on a new connection.
			var wg sync.WaitGroup
			errs := make(chan error, 64)
			for g := 0; g < 16; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 4; i++ {
						resp, err := c.R().Get(srv.URL)
						if err == nil && resp.StatusCode != http.StatusOK {
							err = fmt.Errorf("status %d: %s", resp.StatusCode, resp.String())
						}
						if err != nil {
							errs <- err
							return
						}
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Errorf("concurrent request: %v", err)
			}

			assertNoDirectConns(t, srv, p)
			if _, tunnels := p.stats(); tunnels < 5 {
				t.Fatalf("expected at least 5 tunnels (one per GOAWAY), got %d", tunnels)
			}
		})
	}
}

func TestProxyH2ReconnectAfterServerClose(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newTrackedServer(t, h2EchoHandler(t, false), true, true)
			p := newCountingProxy(t, kind)
			c := proxyClient(p)
			for i := 0; i < 3; i++ {
				resp, err := c.R().Get(srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: proto %s", i, resp.Proto)
				}
				srv.CloseClientConnections()
				time.Sleep(50 * time.Millisecond) // let the client notice the EOF
			}
			assertNoDirectConns(t, srv, p)
			if _, tunnels := p.stats(); tunnels < 3 {
				t.Fatalf("expected at least 3 tunnels, got %d", tunnels)
			}
		})
	}
}

func TestProxyH2ReconnectAfterReadIdleTimeout(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newTrackedServer(t, h2EchoHandler(t, false), true, true)
			p := newCountingProxy(t, kind)
			c := proxyClient(p).
				SetHTTP2ReadIdleTimeout(50 * time.Millisecond).
				SetHTTP2PingTimeout(100 * time.Millisecond)
			resp, err := c.R().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Proto != "HTTP/2.0" {
				t.Fatalf("proto %s", resp.Proto)
			}
			// The path dies silently: the health-check PING is never
			// answered and the client drops the connection.
			p.freezeTunnels()
			time.Sleep(600 * time.Millisecond)

			resp, err = c.R().Get(srv.URL)
			if err != nil {
				t.Fatalf("request after lost connection: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d", resp.StatusCode)
			}
			assertNoDirectConns(t, srv, p)
			if _, tunnels := p.stats(); tunnels < 2 {
				t.Fatalf("expected a second tunnel after the health check failed, got %d", tunnels)
			}
		})
	}
}

func TestProxyForceHTTP2(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newTrackedServer(t, h2EchoHandler(t, true), true, true)
			p := newCountingProxy(t, kind)
			c := proxyClient(p).EnableForceHTTP2()
			for i := 0; i < 3; i++ {
				resp, err := c.R().Get(srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: proto %s", i, resp.Proto)
				}
			}
			assertNoDirectConns(t, srv, p)
		})
	}
}

// A proxy function may pick a different proxy per request (e.g. rotating
// egress). An HTTP/2 connection opened through one proxy must not carry a
// request that was assigned to another proxy.
func TestProxyH2PerRequestProxy(t *testing.T) {
	srv := newTrackedServer(t, h2EchoHandler(t, false), true, true)
	pA := newCountingProxy(t, proxyHTTP)
	pB := newCountingProxy(t, proxySOCKS5)
	var useB atomic.Bool
	c := C().EnableInsecureSkipVerify().SetTimeout(10 * time.Second).
		SetProxy(func(*http.Request) (*url.URL, error) {
			if useB.Load() {
				return pB.URL(), nil
			}
			return pA.URL(), nil
		})

	resp, err := c.R().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if via := resp.String(); !pA.ownsUpstream(via) {
		t.Fatalf("first request reached the server from %s, not through proxy A", via)
	}

	useB.Store(true)
	for i := 0; i < 3; i++ {
		resp, err = c.R().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if via := resp.String(); !pB.ownsUpstream(via) {
			t.Fatalf("request %d assigned to proxy B reached the server from %s (proxy A owns it: %v)",
				i, via, pA.ownsUpstream(via))
		}
	}
	for _, ra := range srv.ln.accepted() {
		if !pA.ownsUpstream(ra) && !pB.ownsUpstream(ra) {
			t.Fatalf("connection from %s bypassed both proxies", ra)
		}
	}
}

func TestProxyH2RedirectAcrossHosts(t *testing.T) {
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			srvB := newTrackedServer(t, h2EchoHandler(t, true), true, true)
			srvA := newTrackedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Connection", "close") // GOAWAY on host A as well
				http.Redirect(w, r, srvB.URL+"/landing", http.StatusFound)
			}), true, true)
			hostB := strings.TrimPrefix(srvB.URL, "https://")
			p := newCountingProxy(t, kind)
			c := proxyClient(p)
			for i := 0; i < 3; i++ {
				resp, err := c.R().Get(srvA.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.StatusCode != http.StatusOK || resp.Response.Request.URL.Host != hostB {
					t.Fatalf("request %d: status %d, final URL %s", i, resp.StatusCode, resp.Response.Request.URL)
				}
			}
			assertNoDirectConns(t, srvA, p)
			assertNoDirectConns(t, srvB, p)
		})
	}
}

func newTrackedH2CServer(t *testing.T, handler http.Handler) *trackedServer {
	t.Helper()
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.Protocols = new(http.Protocols)
	ts.Config.Protocols.SetHTTP1(true)
	ts.Config.Protocols.SetUnencryptedHTTP2(true)
	rl := &recordingListener{Listener: ts.Listener}
	ts.Listener = rl
	ts.Start()
	t.Cleanup(ts.Close)
	return &trackedServer{Server: ts, ln: rl}
}

// HTTP/2 with prior knowledge over cleartext (EnableH2C + EnableForceHTTP2)
// keeps working without a proxy, and goes through the proxy when one is set
// (a CONNECT tunnel for HTTP proxies).
func TestProxyH2C(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		srv := newTrackedH2CServer(t, h2EchoHandler(t, false))
		c := C().EnableH2C().EnableForceHTTP2().SetProxy(nil)
		for i := 0; i < 2; i++ {
			resp, err := c.R().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Proto != "HTTP/2.0" || resp.StatusCode != http.StatusOK {
				t.Fatalf("proto %s status %d body %q", resp.Proto, resp.StatusCode, resp.String())
			}
		}
	})
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			srv := newTrackedH2CServer(t, h2EchoHandler(t, true))
			p := newCountingProxy(t, kind)
			c := C().EnableH2C().EnableForceHTTP2().SetProxyURL(p.URL().String())
			for i := 0; i < 3; i++ {
				resp, err := c.R().Get(srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" || resp.StatusCode != http.StatusOK {
					t.Fatalf("request %d: proto %s status %d body %q", i, resp.Proto, resp.StatusCode, resp.String())
				}
			}
			assertNoDirectConns(t, srv, p)
		})
	}
}

// HTTP/3 (QUIC) cannot be tunneled through the supported proxies; forcing it
// for a proxied request must fail instead of silently going direct.
func TestProxyForceHTTP3Refused(t *testing.T) {
	p := newCountingProxy(t, proxyHTTP)
	c := C().EnableForceHTTP3().SetProxyURL(p.URL().String())
	_, err := c.R().Get("https://127.0.0.1:1/")
	if err == nil || !strings.Contains(err.Error(), "HTTP/3 cannot be used") {
		t.Fatalf("expected HTTP/3+proxy error, got %v", err)
	}
}
