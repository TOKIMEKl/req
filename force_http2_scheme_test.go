package req

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// EnableForceHTTP2 is for https URLs, and for cleartext ones only together
// with EnableH2C (prior knowledge). Without it, HTTP/2 cannot be spoken to an
// http URL: the request fails, as it always did, instead of silently going
// out as HTTP/1.1 - neither directly, nor through a proxy, nor when an https
// response redirects to http. It fails before anything is looked up or
// dialed: the proxy function is not even asked.
func TestForceHTTP2RefusesCleartextWithoutH2C(t *testing.T) {
	newPlain := func(t *testing.T) *trackedServer {
		return newTrackedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, r.Proto)
		}), false, false)
	}
	refused := func(t *testing.T, resp *Response, err error, plain *trackedServer) {
		t.Helper()
		if err == nil {
			t.Fatalf("request served as %s (%q), want an error", resp.Proto, resp.String())
		}
		if !strings.Contains(err.Error(), "http2: unsupported scheme") {
			t.Fatalf("unexpected error: %v", err)
		}
		if n := len(plain.ln.accepted()); n != 0 {
			t.Fatalf("%d connection(s) reached the cleartext server", n)
		}
	}

	t.Run("direct", func(t *testing.T) {
		plain := newPlain(t)
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableForceHTTP2()
		resp, err := c.R().Get(plain.URL)
		refused(t, resp, err, plain)
	})

	t.Run("proxy", func(t *testing.T) {
		plain := newPlain(t)
		p := newCountingProxy(t, proxyHTTP)
		c := C().SetTimeout(5 * time.Second).SetProxyURL(p.URL().String()).EnableForceHTTP2()
		resp, err := c.R().Get(plain.URL)
		refused(t, resp, err, plain)
		if accepted, _ := p.stats(); accepted != 0 {
			t.Fatalf("%d connection(s) reached the proxy", accepted)
		}
	})

	t.Run("proxy-function-not-asked", func(t *testing.T) {
		plain := newPlain(t)
		var asked atomic.Int32
		c := C().SetTimeout(5 * time.Second).EnableForceHTTP2().
			SetProxy(func(*http.Request) (*url.URL, error) {
				asked.Add(1)
				return nil, errors.New("proxy lookup failed")
			})
		resp, err := c.R().Get(plain.URL)
		refused(t, resp, err, plain)
		if n := asked.Load(); n != 0 {
			t.Fatalf("proxy function asked %d time(s) for a request that cannot be sent", n)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		plain := newPlain(t)
		secure := newTrackedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL, http.StatusFound)
		}), true, true)
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableInsecureSkipVerify().EnableForceHTTP2()
		resp, err := c.R().Get(secure.URL)
		refused(t, resp, err, plain)
	})

	// Unchanged: with EnableH2C the cleartext URL is served over HTTP/2.
	t.Run("h2c", func(t *testing.T) {
		srv := newTrackedH2CServer(t, h2EchoHandler(t, false))
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableH2C().EnableForceHTTP2()
		resp, err := c.R().Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Proto != "HTTP/2.0" {
			t.Fatalf("proto %s", resp.Proto)
		}
	})
}

// A WebSocket upgrade request cannot be sent over HTTP/2; the transport
// routes such requests to HTTP/1.1 connections. With HTTP/2 forced it must
// fail, with the HTTP/2 transport's error as before, and not go out as
// HTTP/1.1 (cleartext with EnableH2C) or dial a connection that only offers
// HTTP/1.1 (https).
func TestForceHTTP2RefusesWebSocketUpgrade(t *testing.T) {
	upgrade := map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}
	handler := func(hits *atomic.Int32) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			fmt.Fprint(w, r.Proto)
		})
	}
	refused := func(t *testing.T, resp *Response, err error, srv *trackedServer, hits *atomic.Int32) {
		t.Helper()
		if err == nil {
			t.Fatalf("request served as %s (%q), want an error", resp.Proto, resp.String())
		}
		if !strings.Contains(err.Error(), `http2: invalid Upgrade request header: ["websocket"]`) {
			t.Fatalf("unexpected error: %v", err)
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("%d request(s) reached the server", n)
		}
		if n := len(srv.ln.accepted()); n != 0 {
			t.Fatalf("%d connection(s) reached the server", n)
		}
	}

	t.Run("h2c", func(t *testing.T) {
		var hits atomic.Int32
		srv := newTrackedH2CServer(t, handler(&hits))
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableH2C().EnableForceHTTP2()
		resp, err := c.R().SetHeaders(upgrade).Get(srv.URL)
		refused(t, resp, err, srv, &hits)
	})

	t.Run("https", func(t *testing.T) {
		var hits atomic.Int32
		srv := newTrackedServer(t, handler(&hits), true, true)
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableInsecureSkipVerify().EnableForceHTTP2()
		resp, err := c.R().SetHeaders(upgrade).Get(srv.URL)
		refused(t, resp, err, srv, &hits)
	})

	// Unchanged: without forcing HTTP/2 the upgrade request uses HTTP/1.1.
	t.Run("not-forced", func(t *testing.T) {
		var hits atomic.Int32
		srv := newTrackedServer(t, handler(&hits), true, true)
		c := C().SetTimeout(5 * time.Second).SetProxy(nil).EnableInsecureSkipVerify()
		resp, err := c.R().SetHeaders(upgrade).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Proto != "HTTP/1.1" {
			t.Fatalf("proto %s, want HTTP/1.1", resp.Proto)
		}
	})
}
