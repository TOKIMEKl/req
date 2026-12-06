package req

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Integration coverage for relay-core's needs that is not tied to one of the
// fixes: SOCKS5h remote DNS, PING behavior of HTTP/2 profiles, and plain
// (uncompressed) streaming.

// socks5h sends the host name to the proxy, which resolves it: the client
// never needs to resolve it.
func TestProxySOCKS5hRemoteDNS(t *testing.T) {
	srv := newTrackedServer(t, h2EchoHandler(t, false), true, true)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p := newCountingProxy(t, proxySOCKS5)
	p.hosts = map[string]string{"origin.invalid": "127.0.0.1"} // only the proxy can resolve it
	proxyURL := p.URL()
	proxyURL.Scheme = "socks5h"
	c := C().EnableInsecureSkipVerify().SetTimeout(10 * time.Second).SetProxyURL(proxyURL.String())
	resp, err := c.R().Get("https://origin.invalid:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto %s", resp.Proto)
	}
	p.mu.Lock()
	targets := append([]string(nil), p.targets...)
	p.mu.Unlock()
	if len(targets) != 1 || targets[0] != "origin.invalid:"+port {
		t.Fatalf("proxy was asked for %v, want the host name", targets)
	}
	assertNoDirectConns(t, srv, p)
}

// PING frames are only sent when enabled (SetHTTP2ReadIdleTimeout), as a
// keep-alive health check on idle connections.
func TestHTTP2PingOnlyWhenEnabled(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readIdle  time.Duration
		wantPings bool
	}{
		{"disabled", 0, false},
		{"keepalive", 40 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRawH2Server(t)
			srv.start()
			c := C().EnableInsecureSkipVerify().SetHTTP2ReadIdleTimeout(tc.readIdle)
			if _, err := c.R().Get(srv.URL()); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond) // idle connection
			srv.mu.Lock()
			pings := srv.pings
			srv.mu.Unlock()
			if got := pings > 0; got != tc.wantPings {
				t.Fatalf("client sent %d PING frames", pings)
			}
			if tc.wantPings && pings < 2 {
				t.Fatalf("client sent %d PING frames while idle, want periodic ones", pings)
			}
		})
	}
}

// Server-sent events are readable one by one, as they are sent, and Close
// interrupts a Read waiting for the next one.
func TestStreamingEventsAndCloseInterruptsRead(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "h1"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			next := make(chan struct{}, 4)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for i := 1; i <= 3; i++ {
					fmt.Fprintf(w, "data: %d\n\n", i)
					w.(http.Flusher).Flush()
					select {
					case <-next: // the client read event i
					case <-r.Context().Done():
						return
					}
				}
				<-r.Context().Done() // then nothing more until the client leaves
			}))
			srv.EnableHTTP2 = h2
			srv.StartTLS()
			t.Cleanup(srv.Close)

			c := C().EnableInsecureSkipVerify().SetTimeout(0).DisableAutoReadResponse()
			resp, err := c.R().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 3; i++ {
				want := fmt.Sprintf("data: %d\n\n", i)
				if got := readWithin(t, resp.Body, len(want), 2*time.Second); got != want {
					t.Fatalf("event %d: %q", i, got)
				}
				next <- struct{}{} // only now does the server send the next one
			}
			readErr := make(chan error, 1)
			go func() {
				_, err := resp.Body.Read(make([]byte, 16))
				readErr <- err
			}()
			time.Sleep(50 * time.Millisecond)
			start := time.Now()
			resp.Body.Close()
			select {
			case err := <-readErr:
				if err == nil || err == io.EOF {
					t.Fatalf("interrupted Read returned %v", err)
				}
				if d := time.Since(start); d > 100*time.Millisecond {
					t.Fatalf("Close took %v to interrupt the Read", d)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not interrupt the blocked Read")
			}
		})
	}
}
