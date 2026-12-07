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

	xhttp2 "golang.org/x/net/http2"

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

// connsPerHostState returns the number of MaxConnsPerHost slots in use and
// the number of requests waiting for one.
func connsPerHostState(tr *Transport) (counted, waiting int) {
	tr.connsPerHostMu.Lock()
	defer tr.connsPerHostMu.Unlock()
	for _, n := range tr.connsPerHost {
		counted += n
	}
	for _, q := range tr.connsPerHostWait {
		waiting += q.len()
	}
	return counted, waiting
}

// waitNoH2Conn waits until tr's HTTP/2 pool has no usable connection left for
// url, i.e. until the client has noticed that its connection is gone. It
// finds out by sending requests on cached connections only, bounded like the
// wait itself: a connection that is still handed out but no longer answers
// must not hang the test.
func waitNoH2Conn(t *testing.T, tr *Transport, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	newReq := func() *http.Request {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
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
	for {
		resp, err := tr.t2.RoundTripOnlyCachedConn(newReq(), key)
		if err == nil {
			resp.Body.Close()
		}
		if h2internal.IsNoCachedConnError(err) {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("timed out waiting for the HTTP/2 connection to leave the pool (last attempt: %v)", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// h2Handles is a client whose idle pool holds several HTTP/2 handles of one
// connection, see newH2Handles.
type h2Handles struct {
	c           *Client
	tr          *Transport
	url         string        // answers with the protocol of the request
	holdURL     string        // answers once releaseHeld is called
	holding     *atomic.Int32 // requests being held at holdURL
	releaseHeld func()
	dials       *atomic.Int32 // dials made so far
}

// What newH2Handles does with the connection once the handles are in place.
const (
	h2ConnGoAway = "goaway" // the server retires it with GOAWAY
	h2ConnCut    = "cut"    // the server cuts it
	h2ConnKept   = "kept"   // nothing: it stays usable
)

// newH2Handles makes n concurrent first requests, each of which dials: every
// dial that ends up on HTTP/2 leaves a handle in the idle pool, all for the
// same connection. Then the connection is taken away, or kept, as conn says.
// streamLimit is the server's MAX_CONCURRENT_STREAMS (0: its default); it
// must be above n, or the connection fills up during the setup and further
// dials add connections of their own.
func newH2Handles(t *testing.T, n int, conn string, maxConnsPerHost int, streamLimit uint32) *h2Handles {
	t.Helper()
	release := make(chan struct{})
	var releaseOnce sync.Once
	held := make(chan struct{})
	var heldOnce sync.Once
	releaseHeld := func() { heldOnce.Do(func() { close(held) }) }
	var arrived atomic.Int32
	holding := new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/burst":
			arrived.Add(1)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			if conn == h2ConnGoAway {
				// Go's HTTP/2 server answers this with a GOAWAY.
				w.Header().Set("Connection", "close")
			}
			w.(http.Flusher).Flush()
			time.Sleep(20 * time.Millisecond)
		case "/hold":
			holding.Add(1)
			select {
			case <-held:
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprint(w, r.Proto)
	}))
	if streamLimit > 0 {
		if err := xhttp2.ConfigureServer(srv.Config, &xhttp2.Server{MaxConcurrentStreams: streamLimit}); err != nil {
			t.Fatal(err)
		}
		srv.TLS = srv.Config.TLSConfig
	} else {
		srv.EnableHTTP2 = true
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// Runs before srv.Close, which waits for the handlers: they must not
	// stay blocked, also when the setup below or the test fails half-way.
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(release) })
		releaseHeld()
	})

	// Hold every dial until all n requests are dialing, so that each of them
	// really makes its own connection.
	dials := new(atomic.Int32)
	allDialing := make(chan struct{})
	c := C().EnableInsecureSkipVerify().SetProxy(nil).SetTimeout(10 * time.Second)
	c.SetDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == int32(n) {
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
	tr.MaxIdleConnsPerHost = 4 * n
	tr.MaxConnsPerHost = maxConnsPerHost

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.R().Get(srv.URL + "/burst"); err != nil {
				errs <- err
			}
		}()
	}
	// One connection carries the requests; every other dial only left its
	// handle in the idle pool.
	waitFor(t, 5*time.Second, "every dial to leave its HTTP/2 handle", func() bool {
		return idleH2Handles(tr) == n
	})
	waitFor(t, 5*time.Second, "all requests to reach the server", func() bool {
		return arrived.Load() == int32(n)
	})
	releaseOnce.Do(func() { close(release) })
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("setup request: %v", err)
	}

	if conn == h2ConnCut {
		srv.CloseClientConnections()
	}
	if conn != h2ConnKept {
		waitNoH2Conn(t, tr, srv.URL+"/")
	}
	if got := idleH2Handles(tr); got != n {
		t.Fatalf("setup: %d HTTP/2 handles in the idle pool, want %d", got, n)
	}
	return &h2Handles{
		c: c, tr: tr, url: srv.URL + "/",
		holdURL: srv.URL + "/hold", holding: holding, releaseHeld: releaseHeld,
		dials: dials,
	}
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
		conn            string
		maxConnsPerHost int
	}{
		{"goaway", h2ConnGoAway, 0},
		{"closed", h2ConnCut, 0},
		{"goaway/max-conns-per-host", h2ConnGoAway, burst},
		{"closed/max-conns-per-host", h2ConnCut, burst},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newH2Handles(t, burst, tc.conn, tc.maxConnsPerHost, 0)
			for i := 0; i < 3; i++ {
				resp, err := f.c.R().Get(f.url)
				if err != nil {
					t.Fatalf("request %d after the connection was lost: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: proto %s", i, resp.Proto)
				}
			}
			if n := f.dials.Load(); n != burst+1 {
				t.Fatalf("%d dials, want %d (the burst and one reconnect)", n, burst+1)
			}
			// The stale handles are gone, with their MaxConnsPerHost slots;
			// the new connection's handle is there (its dial goroutine adds
			// it after handing the connection to the request).
			waitFor(t, 5*time.Second, "one HTTP/2 handle in the idle pool", func() bool {
				return idleH2Handles(f.tr) == 1
			})
			counted, waiting := connsPerHostState(f.tr)
			if want := min(tc.maxConnsPerHost, 1); counted != want || waiting != 0 {
				t.Fatalf("connections counted per host: %d (want %d), requests waiting for a slot: %d", counted, want, waiting)
			}
		})
	}
}

// The same when the connection is still there but at the server's stream
// limit: the next request gets a new connection, as it always did in this
// mode (without SetHTTP2SingleConnPerHost), however many handles are left in
// the idle pool. They all lead to the full connection, so the request must
// not spend its retries walking through them.
func TestH2IdleHandlesOfFullConnection(t *testing.T) {
	const (
		handles = maxH2NotSentRetries + 6
		streams = handles + 4 // the server's limit per connection
	)
	f := newH2Handles(t, handles, h2ConnKept, 0, streams)
	// Fill the connection with requests that stay open.
	var wg sync.WaitGroup
	defer func() {
		f.releaseHeld()
		wg.Wait()
	}()
	for i := 1; i <= streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.c.R().Get(f.holdURL)
		}()
		waitFor(t, 5*time.Second, "held requests to reach the server", func() bool {
			return f.holding.Load() == int32(i)
		})
	}
	if n := f.dials.Load(); n != handles {
		t.Fatalf("setup: %d dials, want %d (the held requests share the connection)", n, handles)
	}

	resp, err := f.c.R().Get(f.url)
	if err != nil {
		t.Fatalf("request while the connection is full: %v", err)
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("proto %s", resp.Proto)
	}
	if n := f.dials.Load(); n != handles+1 {
		t.Fatalf("%d dials, want %d (one new connection)", n, handles+1)
	}
}

// A request that is handed an HTTP/2 handle and gives up before using it
// (its context ended while the connection was being delivered) returns the
// handle to the idle pool. A handle that was retired in the meantime, with
// its MaxConnsPerHost slot, must stay out: back in the pool it would be
// retired again later, and the slot count would underflow (a panic).
func TestH2RetiredHandleStaysOutOfIdlePool(t *testing.T) {
	const handles = 2
	for _, tc := range []struct {
		name   string
		handed int // index of the handle that the request giving up was handed
	}{
		{"handle-of-the-retiring-request", handles - 1}, // the newest: the next request is handed it too
		{"another-handle", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newH2Handles(t, handles, h2ConnCut, handles, 0)
			var idle []*persistConn
			f.tr.idleMu.Lock()
			for _, list := range f.tr.idleConn {
				idle = append(idle, list...)
			}
			f.tr.idleMu.Unlock()
			if len(idle) != handles {
				t.Fatalf("setup: %d idle connections, want %d", len(idle), handles)
			}
			pc := idle[tc.handed]
			gaveUp := &wantConn{key: pc.cacheKey, result: make(chan connOrError, 1)}
			if !gaveUp.tryDeliver(pc, nil, time.Now()) {
				t.Fatal("setup: handle not delivered")
			}

			// Another request finds the connection gone, retires the stale
			// handles and reconnects.
			if _, err := f.c.R().Get(f.url); err != nil {
				t.Fatal(err)
			}
			waitFor(t, 5*time.Second, "the new connection's handle in the idle pool", func() bool {
				return idleH2Handles(f.tr) >= 1
			})

			gaveUp.cancel(f.tr, context.Canceled)

			if n := idleH2Handles(f.tr); n != 1 {
				t.Fatalf("%d HTTP/2 handles in the idle pool after a retired one was returned, want 1", n)
			}
			if counted, _ := connsPerHostState(f.tr); counted != 1 {
				t.Fatalf("connections counted per host: %d, want 1", counted)
			}
			f.tr.CloseIdleConnections() // must not underflow the count
			if counted, _ := connsPerHostState(f.tr); counted != 0 {
				t.Fatalf("connections counted per host after CloseIdleConnections: %d, want 0", counted)
			}
		})
	}
}
