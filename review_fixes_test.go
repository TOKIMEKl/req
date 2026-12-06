package req

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for defects found while reviewing the hardening changes.

// opaqueCtx hides its cancelCtx from the context package, so that every
// context derived from it with WithCancel is tracked by a goroutine until one
// of them is canceled: a derived context that is never canceled shows up as
// a leaked goroutine.
type opaqueCtx struct{ context.Context }

func (opaqueCtx) Value(any) any { return nil }

func countGoroutines(substr string) int {
	buf := make([]byte, 8<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), substr)
}

// A request served by an idle (keep-alive) connection must not leave its
// dial context attached to the request's parent context.
func TestDialContextReleasedWithoutDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := opaqueCtx{parent} // a long-lived, service-wide context
	hc := &http.Client{Transport: T().SetProxy(nil)}
	before := countGoroutines("propagateCancel")
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body) // read to EOF: the connection is reused, no dial
		resp.Body.Close()
	}
	time.Sleep(50 * time.Millisecond)
	if leaked := countGoroutines("propagateCancel") - before; leaked > 5 {
		t.Fatalf("%d dial contexts still attached to the parent context after 100 requests", leaked)
	}
}

// h2ReconnectServer closes the connection after every response (GOAWAY),
// so every request needs a new connection.
func h2ReconnectServer(t *testing.T) (*httptest.Server, *timedListener) {
	return newTimedH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		fmt.Fprint(w, "ok")
	}), 0)
}

// A dial delayed by the reconnect interval and abandoned by its request
// must not push later dials further out.
func TestH2ReconnectIntervalAbandonedDial(t *testing.T) {
	const interval = 400 * time.Millisecond
	srv, _ := h2ReconnectServer(t)
	c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).SetHTTP2ReconnectInterval(interval)
	start := time.Now()
	if _, err := c.R().Get(srv.URL); err != nil { // dials at ~0
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	c.R().SetContext(ctx2).Get(srv.URL) // waits for the interval, gives up at ~150ms
	time.Sleep(time.Until(start.Add(200 * time.Millisecond)))
	ctx3, cancel3 := context.WithDeadline(context.Background(), start.Add(650*time.Millisecond))
	defer cancel3()
	if _, err := c.R().SetContext(ctx3).Get(srv.URL); err != nil {
		t.Fatalf("request after an abandoned delayed dial failed after %v: %v (the next dial was due at %v)",
			time.Since(start), err, interval)
	}
}

// slowDialer adds latency to every dial and optionally fails it.
func slowDialer(latency time.Duration, fail bool, dials *atomic.Int32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		select {
		case <-time.After(latency):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if fail {
			return nil, errors.New("dial failed")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

// Single-connection mode must not serialize dials when the host only speaks
// HTTP/1.1, nor when the shared dial fails.
func TestH2SingleConnNoSerializedDials(t *testing.T) {
	t.Run("http1-host", func(t *testing.T) {
		// Requests are long enough that connections are not reused in the
		// meantime: each request needs its own connection.
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(500 * time.Millisecond)
			fmt.Fprint(w, r.Proto)
		}))
		srv.StartTLS() // HTTP/1.1 only
		defer srv.Close()
		var dials atomic.Int32
		c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).SetDial(slowDialer(150*time.Millisecond, false, &dials))
		start := time.Now()
		if f := concurrentGets(c, srv.URL, 6); len(f) != 0 {
			t.Fatalf("%d failed: %v", len(f), f[0])
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("6 concurrent 500ms requests took %v with 150ms dials: dials were serialized", d)
		}
	})
	t.Run("failing-dial", func(t *testing.T) {
		var dials atomic.Int32
		c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).SetDial(slowDialer(100*time.Millisecond, true, &dials))
		start := time.Now()
		if f := concurrentGets(c, "https://127.0.0.1:1/", 6); len(f) != 6 {
			t.Fatalf("%d of 6 requests failed, want all", len(f))
		}
		if d := time.Since(start); d > 400*time.Millisecond {
			t.Fatalf("6 failing requests took %v with 100ms dials: dials were serialized", d)
		}
		// One shared dial and one shared retry, not one dial per request.
		if n := dials.Load(); n != 2 {
			t.Fatalf("%d dials for 6 requests to a failing host, want 2", n)
		}
	})
}

// Concurrent leaders/followers giving up while dials fail, with a
// MaxConnsPerHost queue: no data race (go test -race), no request hangs.
func TestH2SingleConnChurn(t *testing.T) {
	var dials atomic.Int32
	c := C().EnableInsecureSkipVerify().SetHTTP2SingleConnPerHost(true).
		SetDial(slowDialer(2*time.Millisecond, true, &dials))
	c.Transport.MaxConnsPerHost = 1
	var wg sync.WaitGroup
	done := make(chan struct{})
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(1+i%5)*time.Millisecond)
			defer cancel()
			c.R().SetContext(ctx).Get("https://127.0.0.1:1/")
		}(i)
	}
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("requests hung")
	}
	// A request after the churn still gets a dial of its own.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	before := dials.Load()
	c.R().SetContext(ctx).Get("https://127.0.0.1:1/")
	if dials.Load() == before {
		t.Fatal("no dial for a request after the churn: a coalesced dial is stuck")
	}
}

// EnableH2C installs a cleartext "TLS" dialer; it must honor the request
// context like every other dial (it used net.Dial, which ignores it).
func TestEnableH2CDialHonorsContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	tr := T().EnableH2C()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := tr.DialTLSContext(ctx, "tcp", ln.Addr().String())
	if err == nil {
		conn.Close()
		t.Fatal("dial with a canceled context succeeded")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
}
