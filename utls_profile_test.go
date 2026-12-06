package req

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Integration: uTLS handshakes by ClientHelloID or ClientHelloSpec, with
// RootCAs, ServerName and ALPN taken from the caller's tls.Config, and TLS
// session caches separated per profile (and per proxy).

type helloRecord struct {
	sni  string
	alpn []string
}

type helloServer struct {
	*httptest.Server
	mu     sync.Mutex
	hellos []helloRecord
}

func newHelloServer(t *testing.T) *helloServer {
	t.Helper()
	s := &helloServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Proto)
	}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.hellos = append(s.hellos, helloRecord{sni: chi.ServerName, alpn: append([]string(nil), chi.SupportedProtos...)})
			s.mu.Unlock()
			return nil, nil
		},
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *helloServer) last(t *testing.T) helloRecord {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hellos) == 0 {
		t.Fatal("no ClientHello seen")
	}
	return s.hellos[len(s.hellos)-1]
}

// dialTo returns a dialer that connects every address to target, so that
// requests can use a host name.
func dialTo(target string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func TestUTLSProfileALPNFollowsTLSConfig(t *testing.T) {
	srv := newHelloServer(t)
	cases := []struct {
		name       string
		profile    UTLSProfile
		nextProtos []string // nil: keep the transport's default config
		wantALPN   []string
		wantProto  string
	}{
		{"chrome/default-config", UTLSProfile{ClientHelloID: utls.HelloChrome_120}, nil, []string{"h2", "http/1.1"}, "HTTP/2.0"},
		{"chrome/h2-only", UTLSProfile{ClientHelloID: utls.HelloChrome_120}, []string{"h2"}, []string{"h2"}, "HTTP/2.0"},
		{"firefox/h1-only", UTLSProfile{ClientHelloID: utls.HelloFirefox_120}, []string{"http/1.1"}, []string{"http/1.1"}, "HTTP/1.1"},
		{"spec/h2-only", UTLSProfile{ClientHelloSpec: func() (*utls.ClientHelloSpec, error) {
			s, err := utls.UTLSIdToSpec(utls.HelloChrome_120)
			return &s, err
		}}, []string{"h2"}, []string{"h2"}, "HTTP/2.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := C().EnableInsecureSkipVerify().SetUTLSProfile(tc.profile)
			if tc.nextProtos != nil {
				c.GetTLSClientConfig().NextProtos = tc.nextProtos
			}
			resp, err := c.R().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if got := srv.last(t).alpn; !reflect.DeepEqual(got, tc.wantALPN) {
				t.Fatalf("offered ALPN %v, want %v", got, tc.wantALPN)
			}
			if resp.Proto != tc.wantProto {
				t.Fatalf("proto %s, want %s", resp.Proto, tc.wantProto)
			}
		})
	}
}

func TestUTLSServerNameAndRootCAsFromTLSConfig(t *testing.T) {
	srv := newHelloServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate()) // valid for example.com and 127.0.0.1
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	target := "https://origin.test:" + port

	for name, configure := range map[string]func(c *Client){
		"profile":           func(c *Client) { c.SetUTLSProfile(UTLSProfile{ClientHelloID: utls.HelloChrome_120}) },
		"SetTLSFingerprint": func(c *Client) { c.SetTLSFingerprintChrome() },
		"SetTLSFingerprintS": func(c *Client) {
			c.SetTLSFingerprintSpec(func() utls.ClientHelloSpec { s, _ := utls.UTLSIdToSpec(utls.HelloChrome_120); return s })
		},
	} {
		t.Run(name, func(t *testing.T) {
			// ServerName from the config is the SNI and the verified name.
			c := C().SetDial(dialTo(srv.Listener.Addr().String())).
				SetTLSClientConfig(&tls.Config{RootCAs: pool, ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}})
			configure(c)
			if _, err := c.R().Get(target); err != nil {
				t.Fatalf("with ServerName and RootCAs: %v", err)
			}
			if got := srv.last(t).sni; got != "example.com" {
				t.Fatalf("SNI %q, want example.com", got)
			}

			// Without ServerName the dialed host is used, and the
			// certificate (not valid for origin.test) is rejected.
			c = C().SetDial(dialTo(srv.Listener.Addr().String())).
				SetTLSClientConfig(&tls.Config{RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}})
			configure(c)
			_, err := c.R().Get(target)
			if err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("got %v, want a certificate verification error", err)
			}
			if got := srv.last(t).sni; got != "origin.test" {
				t.Fatalf("SNI %q, want origin.test", got)
			}
		})
	}
}

// A WebSocket upgrade needs HTTP/1.1: only "http/1.1" may be offered.
func TestUTLSHTTP1OnlyRequestOffersOnlyHTTP1(t *testing.T) {
	srv := newHelloServer(t)
	for name, configure := range map[string]func(c *Client){
		"profile":           func(c *Client) { c.SetUTLSProfile(UTLSProfile{ClientHelloID: utls.HelloChrome_120}) },
		"SetTLSFingerprint": func(c *Client) { c.SetTLSFingerprintChrome() },
	} {
		t.Run(name, func(t *testing.T) {
			c := C().EnableInsecureSkipVerify()
			configure(c)
			_, err := c.R().SetHeader("Connection", "Upgrade").SetHeader("Upgrade", "websocket").Get(srv.URL)
			if got := srv.last(t).alpn; !reflect.DeepEqual(got, []string{"http/1.1"}) {
				t.Fatalf("offered ALPN %v for an upgrade request (err %v)", got, err)
			}
		})
	}
}

func TestUTLSSessionCachePerProfileAndProxy(t *testing.T) {
	srv := newHelloServer(t)
	profile := func() UTLSProfile { return UTLSProfile{ClientHelloID: utls.HelloChrome_112_PSK_Shuf} }
	resumed := func(c *Client, url string) bool {
		t.Helper()
		resp, err := c.R().Get(url)
		if err != nil {
			t.Fatal(err)
		}
		if resp.TLS == nil {
			t.Fatal("no TLS state")
		}
		return resp.TLS.DidResume
	}

	// One profile: the second connection resumes the first one's session.
	a := C().EnableInsecureSkipVerify().DisableKeepAlives().SetUTLSProfile(profile())
	if resumed(a, srv.URL) {
		t.Fatal("first handshake resumed")
	}
	if !resumed(a, srv.URL) {
		t.Fatal("second handshake of the same profile did not resume")
	}
	// Another profile never sees those sessions.
	b := C().EnableInsecureSkipVerify().DisableKeepAlives().SetUTLSProfile(profile())
	if resumed(b, srv.URL) {
		t.Fatal("a different profile resumed a foreign session")
	}

	// Sessions made through one proxy are not resumed through another.
	pA, pB := newCountingProxy(t, proxyHTTP), newCountingProxy(t, proxySOCKS5)
	var viaB atomic.Bool
	p := C().EnableInsecureSkipVerify().DisableKeepAlives().SetUTLSProfile(profile()).
		SetProxy(func(*http.Request) (*url.URL, error) {
			if viaB.Load() {
				return pB.URL(), nil
			}
			return pA.URL(), nil
		})
	resumed(p, srv.URL) // via A, fresh
	if !resumed(p, srv.URL) {
		t.Fatal("did not resume through the same proxy")
	}
	viaB.Store(true)
	if resumed(p, srv.URL) {
		t.Fatal("resumed through proxy B a session established through proxy A")
	}
	viaB.Store(false)
	if !resumed(p, srv.URL) {
		t.Fatal("did not resume through proxy A again")
	}
	_ = time.Second
}
