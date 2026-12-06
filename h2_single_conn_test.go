package req

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
)

// Integration: in profile (single-connection) mode a host gets one HTTP/2
// connection, and reconnections are paced.

// timedListener records when connections are accepted.
type timedListener struct {
	net.Listener
	mu    sync.Mutex
	times []time.Time
}

func (l *timedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.times = append(l.times, time.Now())
		l.mu.Unlock()
	}
	return c, err
}

func (l *timedListener) accepted() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.times...)
}

func newTimedH2Server(t *testing.T, h http.Handler, maxStreams uint32) (*httptest.Server, *timedListener) {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	if err := xhttp2.ConfigureServer(ts.Config, &xhttp2.Server{MaxConcurrentStreams: maxStreams}); err != nil {
		t.Fatal(err)
	}
	ts.TLS = ts.Config.TLSConfig
	tl := &timedListener{Listener: ts.Listener}
	ts.Listener = tl
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, tl
}

func concurrentGets(c *Client, url string, n int) (failures []error) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.R().Get(url)
			if err == nil && resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("status %d", resp.StatusCode)
			}
			if err != nil {
				mu.Lock()
				failures = append(failures, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return failures
}

func TestH2SingleConnPerHost(t *testing.T) {
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(30 * time.Millisecond)
		fmt.Fprint(w, r.Proto)
	})

	// The client must never exceed the server's stream limit once it has
	// acknowledged it (net/http's server resets such streams with
	// PROTOCOL_ERROR, which makes the connection unusable).
	countProtocolResets := func(c *Client) *atomic.Int32 {
		var n atomic.Int32
		c.Transport.t2.CountError = func(errType string) {
			if strings.Contains(errType, "rststream_PROTOCOL") {
				n.Add(1)
			}
		}
		return &n
	}

	t.Run("profile", func(t *testing.T) {
		srv, tl := newTimedH2Server(t, slow, 2)
		c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true)
		resets := countProtocolResets(c)
		if f := concurrentGets(c, srv.URL, 20); len(f) != 0 {
			t.Fatalf("%d requests failed: %v", len(f), f[0])
		}
		if n := len(tl.accepted()); n != 1 {
			t.Fatalf("server accepted %d connections, want 1 (PROTOCOL_ERROR resets: %d)", n, resets.Load())
		}
		if n := resets.Load(); n != 0 {
			t.Fatalf("%d streams reset with PROTOCOL_ERROR", n)
		}
	})

	// Default behavior is unchanged: requests above the server's stream
	// limit (and concurrent first requests) use more connections.
	t.Run("default", func(t *testing.T) {
		srv, tl := newTimedH2Server(t, slow, 2)
		c := C().EnableInsecureSkipVerify()
		resets := countProtocolResets(c)
		if f := concurrentGets(c, srv.URL, 20); len(f) != 0 {
			t.Fatalf("%d requests failed: %v", len(f), f[0])
		}
		if n := resets.Load(); n != 0 {
			t.Fatalf("%d streams reset with PROTOCOL_ERROR", n)
		}
		if n := len(tl.accepted()); n < 2 {
			t.Fatalf("server accepted %d connections, expected several without single-connection mode", n)
		}
	})
}

func TestH2ReconnectInterval(t *testing.T) {
	const interval = 150 * time.Millisecond
	srv, tl := newTimedH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close") // GOAWAY: every request needs a new connection
		fmt.Fprint(w, "ok")
	}), 0)
	c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).SetHTTP2ReconnectInterval(interval)
	for i := 0; i < 4; i++ {
		if _, err := c.R().Get(srv.URL); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		time.Sleep(10 * time.Millisecond) // let the GOAWAY be processed
	}
	times := tl.accepted()
	if len(times) < 4 {
		t.Fatalf("server accepted %d connections, want >= 4", len(times))
	}
	for i := 1; i < len(times); i++ {
		if gap := times[i].Sub(times[i-1]); gap < interval-20*time.Millisecond {
			t.Fatalf("connections %d and %d were %v apart, want >= %v", i-1, i, gap, interval)
		}
	}
}

// When the shared dial fails, the requests that waited for it dial again
// instead of hanging or failing with it.
func TestH2SingleConnDialFailureReleasesFollowers(t *testing.T) {
	srv, _ := newTimedH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}), 0)
	var dials atomic.Int32
	c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).SetTimeout(10 * time.Second).
		SetDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dials.Add(1) == 1 {
				time.Sleep(50 * time.Millisecond) // let the other requests queue up
				return nil, errors.New("first dial fails")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		})
	failures := concurrentGets(c, srv.URL, 8)
	if len(failures) != 1 {
		t.Fatalf("%d requests failed (%v), want exactly the one whose dial failed", len(failures), failures)
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d dials, want 2 (the failed one and one shared connection)", n)
	}
}

// Against an HTTP/1.1-only server the mode must not serialize requests.
func TestH2SingleConnHTTP1Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(w, r.Proto)
	}))
	srv.StartTLS() // HTTP/1.1 only
	t.Cleanup(srv.Close)
	c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true)
	start := time.Now()
	if f := concurrentGets(c, srv.URL, 8); len(f) != 0 {
		t.Fatalf("%d requests failed: %v", len(f), f[0])
	}
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Fatalf("8 concurrent requests of 100ms took %v: serialized", d)
	}
}

// A dial leader parked for a MaxConnsPerHost slot may leave before its dial
// starts; the requests that were waiting for its dial must not keep waiting.
func TestH2SingleConnLeaderLeavesBeforeDialing(t *testing.T) {
	srv, _ := newTimedH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}), 0)
	tr := T().SetHTTP2SingleConnPerHost(true).SetProxy(nil)
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.MaxConnsPerHost = 1
	u, _ := url.Parse(srv.URL)
	key := (&connectMethod{targetScheme: "https", targetAddr: canonicalAddr(u)}).key()
	// Something else holds the only slot for this host.
	tr.connsPerHostMu.Lock()
	tr.connsPerHost = map[connectMethodKey]int{key: 1}
	tr.connsPerHostMu.Unlock()
	hc := &http.Client{Transport: tr}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	go func() {
		req, _ := http.NewRequestWithContext(leaderCtx, "GET", srv.URL, nil)
		if resp, err := hc.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(50 * time.Millisecond) // the leader is parked for the slot

	followerCtx, cancelFollower := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelFollower()
	followerErr := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(followerCtx, "GET", srv.URL, nil)
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		followerErr <- err
	}()
	time.Sleep(50 * time.Millisecond) // the follower waits for the leader's dial

	cancelLeader() // leaves without ever dialing
	time.Sleep(50 * time.Millisecond)
	tr.decConnsPerHost(key) // the slot frees up

	select {
	case err := <-followerErr:
		if err != nil {
			t.Fatalf("follower failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower kept waiting for a dial that never started")
	}
}
