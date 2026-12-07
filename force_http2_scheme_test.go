package req

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// EnableForceHTTP2 is for https URLs, and for cleartext ones only together
// with EnableH2C (prior knowledge). Without it, HTTP/2 cannot be spoken to an
// http URL: the request fails, as it always did, instead of silently going
// out as HTTP/1.1 - neither directly, nor through a proxy, nor when an https
// response redirects to http.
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
