package req

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// The Alt-Svc (HTTP/3) probe must follow the proxy decision of the request
// that received the header, even if the proxy function would answer
// differently when asked again.
func TestAltSvcProbeNotStartedForProxiedRequest(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_, udpPort, _ := net.SplitHostPort(udp.LocalAddr().String())
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":`+udpPort+`"`)
		fmt.Fprint(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	p := newCountingProxy(t, proxyHTTP)
	var calls atomic.Int32
	c := C().EnableInsecureSkipVerify().EnableHTTP3().SetProxy(func(*http.Request) (*url.URL, error) {
		if calls.Add(1)%2 == 1 {
			return p.URL(), nil // odd calls: through the proxy
		}
		return nil, nil
	})
	if _, err := c.R().Get(srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, tunnels := p.stats(); tunnels != 1 {
		t.Fatalf("request did not go through the proxy (%d tunnels)", tunnels)
	}
	udp.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _, err := udp.ReadFrom(make([]byte, 2048)); err == nil {
		t.Fatalf("a direct QUIC packet (%d bytes) was sent for a request that went through the proxy", n)
	}
}

// With HTTP/3 enabled, an Alt-Svc header on a direct request starts a QUIC
// probe in the background; it used to crash the process (nil QUIC
// transport) when no HTTP/3 round trip had run yet, e.g. when the header came
// on a plain HTTP response.
func TestAltSvcProbeDoesNotCrash(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0") // swallows the probe
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	_, udpPort, _ := net.SplitHostPort(udp.LocalAddr().String())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", `h3=":`+udpPort+`"`)
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	c := C().EnableInsecureSkipVerify().EnableHTTP3().SetProxy(nil)
	if _, err := c.R().Get(srv.URL); err != nil {
		t.Fatal(err)
	}
	// The probe dials in the background; a crash would kill the test binary.
	udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := udp.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatalf("no QUIC probe was sent: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
}
