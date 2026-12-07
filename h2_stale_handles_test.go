package req

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	h2internal "github.com/imroc/req/v3/internal/http2"
)

// idleH2Handles returns the number of HTTP/2 handles in tr's idle pool.
func idleH2Handles(tr *Transport) int {
	tr.idleMu.Lock()
	defer tr.idleMu.Unlock()
	n := 0
	for _, list := range tr.idleConn {
		for _, pc := range list {
			if pc.alt != nil {
				n++
			}
		}
	}
	return n
}

// waitNoH2Conn waits until tr's HTTP/2 pool has no usable connection left for
// url, i.e. until the client has noticed that its connection is gone.
func waitNoH2Conn(t *testing.T, tr *Transport, url string) {
	t.Helper()
	newReq := func() *http.Request {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	cm, err := tr.connectMethodForRequest(&transportRequest{Request: newReq()})
	if err != nil {
		t.Fatal(err)
	}
	key := cm.key().String()
	waitFor(t, 5*time.Second, "the HTTP/2 connection to leave the pool", func() bool {
		resp, err := tr.t2.RoundTripOnlyCachedConn(newReq(), key)
		if err == nil {
			resp.Body.Close()
		}
		return h2internal.IsNoCachedConnError(err)
	})
}

// A request must not fail because the idle pool still holds handles of an
// HTTP/2 connection that is gone. Every dial that ends up on HTTP/2 leaves a
// handle there, all for the same pool entry, so with MaxIdleConnsPerHost
// raised a burst of concurrent first requests leaves more stale handles
// behind than a single request is allowed to retry on.
func TestH2StaleIdleHandlesAfterConnectionLoss(t *testing.T) {
	const burst = maxH2NotSentRetries + 6
	for _, tc := range []struct {
		name            string
		goAway          bool // the server retires the connection with GOAWAY, else it is cut
		maxConnsPerHost int
	}{
		{"goaway", true, 0},
		{"closed", false, 0},
		{"goaway/max-conns-per-host", true, burst},
		{"closed/max-conns-per-host", false, burst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			var arrived atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/burst" {
					arrived.Add(1)
					<-release
					if tc.goAway {
						// Go's HTTP/2 server answers this with a GOAWAY.
						w.Header().Set("Connection", "close")
					}
					w.(http.Flusher).Flush()
					time.Sleep(20 * time.Millisecond)
				}
				fmt.Fprint(w, r.Proto)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()

			// Hold every dial until the whole burst is dialing, so that each
			// request really makes its own connection.
			var dials atomic.Int32
			allDialing := make(chan struct{})
			c := C().EnableInsecureSkipVerify().SetProxy(nil).SetTimeout(10 * time.Second)
			c.SetDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) == burst {
					close(allDialing)
				}
				select {
				case <-allDialing:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return zeroDialer.DialContext(ctx, network, addr)
			})
			tr := c.GetTransport()
			tr.MaxIdleConnsPerHost = 4 * burst
			tr.MaxConnsPerHost = tc.maxConnsPerHost

			var wg sync.WaitGroup
			errs := make(chan error, burst)
			for i := 0; i < burst; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := c.R().Get(srv.URL + "/burst"); err != nil {
						errs <- err
					}
				}()
			}
			// One connection carries the burst; every other dial only left
			// its handle in the idle pool.
			waitFor(t, 5*time.Second, "every dial to leave its HTTP/2 handle", func() bool {
				return idleH2Handles(tr) == burst
			})
			waitFor(t, 5*time.Second, "the whole burst to reach the server", func() bool {
				return arrived.Load() == burst
			})
			close(release)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatalf("burst request: %v", err)
			}

			if !tc.goAway {
				srv.CloseClientConnections()
			}
			waitNoH2Conn(t, tr, srv.URL+"/")
			if n := idleH2Handles(tr); n <= maxH2NotSentRetries {
				t.Fatalf("setup: %d stale handles, need more than %d", n, maxH2NotSentRetries)
			}

			for i := 0; i < 3; i++ {
				resp, err := c.R().Get(srv.URL + "/")
				if err != nil {
					t.Fatalf("request %d after the connection was lost: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: proto %s", i, resp.Proto)
				}
			}
			if n := dials.Load(); n != burst+1 {
				t.Fatalf("%d dials, want %d (the burst and one reconnect)", n, burst+1)
			}
			// The stale handles are gone, with their MaxConnsPerHost slots;
			// the new connection's handle is there (its dial goroutine adds
			// it after handing the connection to the request).
			waitFor(t, 5*time.Second, "one HTTP/2 handle in the idle pool", func() bool {
				return idleH2Handles(tr) == 1
			})
			tr.connsPerHostMu.Lock()
			counted, waiting := 0, 0
			for _, n := range tr.connsPerHost {
				counted += n
			}
			for _, q := range tr.connsPerHostWait {
				waiting += q.len()
			}
			tr.connsPerHostMu.Unlock()
			if want := min(tc.maxConnsPerHost, 1); counted != want || waiting != 0 {
				t.Fatalf("connections counted per host: %d (want %d), requests waiting for a slot: %d", counted, want, waiting)
			}
		})
	}
}
