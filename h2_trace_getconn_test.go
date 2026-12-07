package req

import (
	"context"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// The httptrace GetConn hook gets a "host:port": the first hop when a
// connection is set up, the target when an HTTP/2 connection is reused (as
// before the HTTP/2 pool was keyed by connect method). It must never get the
// pool key itself: the key embeds the proxy URL, including its credentials,
// and trace hooks typically feed logs and tracing backends.
func TestH2TraceGetConnHostPort(t *testing.T) {
	for _, via := range []string{"direct", "proxy-with-credentials"} {
		t.Run(via, func(t *testing.T) {
			srv := newTrackedServer(t, h2EchoHandler(t, false), true, true)
			target := srv.Listener.Addr().String()
			firstHop := target
			c := C().EnableInsecureSkipVerify().SetTimeout(5 * time.Second)
			if via == "direct" {
				c.SetProxy(nil)
			} else {
				p := newCountingProxy(t, proxyHTTP)
				pu := p.URL()
				pu.User = url.UserPassword("relayuser", "s3cr3t-pass")
				c.SetProxyURL(pu.String())
				firstHop = p.ln.Addr().String()
			}

			var mu sync.Mutex
			var got []string
			for i := 0; i < 3; i++ {
				ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
					GetConn: func(hostPort string) {
						mu.Lock()
						got = append(got, hostPort)
						mu.Unlock()
					},
				})
				resp, err := c.R().SetContext(ctx).Get(srv.URL)
				if err != nil {
					t.Fatalf("request %d: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" {
					t.Fatalf("request %d: proto %s", i, resp.Proto)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			for _, hp := range got {
				if strings.Contains(hp, "s3cr3t-pass") || strings.Contains(hp, "relayuser") {
					t.Fatalf("proxy credentials leaked to the GetConn hook: %q", got)
				}
			}
			// One connection, then two requests that reuse it.
			if want := []string{firstHop, target, target}; !reflect.DeepEqual(got, want) {
				t.Fatalf("GetConn hook got %q, want %q", got, want)
			}
		})
	}
}
