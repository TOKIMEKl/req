package req

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// R5: the proxy phase deadline is configurable and defaults to >= 30s.
func TestSetProxyConnectTimeout(t *testing.T) {
	if d := T().proxyConnectTimeout(); d < 30*time.Second {
		t.Fatalf("default proxy connect timeout %v, want >= 30s", d)
	}
	for _, kind := range []proxyKind{proxyHTTP, proxySOCKS5} {
		t.Run(string(kind), func(t *testing.T) {
			p := newCountingProxy(t, kind)
			p.hang.Store(true)
			c := C().SetTimeout(0).SetProxyConnectTimeout(150 * time.Millisecond).SetProxyURL(p.URL().String())
			start := time.Now()
			select {
			case err := <-doAsync(c, nil, hungTarget):
				var ne net.Error
				if !errors.Is(err, context.DeadlineExceeded) && !(errors.As(err, &ne) && ne.Timeout()) {
					t.Fatalf("got %v, want a timeout", err)
				}
				if elapsed := time.Since(start); elapsed > 2*time.Second {
					t.Fatalf("proxy connect timeout of 150ms took %v", elapsed)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("SetProxyConnectTimeout was not applied")
			}
		})
	}
}
