package req

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imroc/req/v3/http2"
	xhttp2 "golang.org/x/net/http2"
)

// R4: concurrent requests while servers push (PUSH_PROMISE), rotate
// connections (GOAWAY) and the client actively closes connections must not
// race (go test -race) and must all succeed or fail with an identifiable
// error.

// A profile that does not disable server push (SETTINGS_ENABLE_PUSH keeps
// its default of 1, as in Safari/Firefox-style profiles) and announces a
// header list limit.
var pushEnabledProfile = []http2.Setting{
	{ID: http2.SettingHeaderTableSize, Val: 65536},
	{ID: http2.SettingInitialWindowSize, Val: 4194304},
	{ID: http2.SettingMaxConcurrentStreams, Val: 100},
	{ID: http2.SettingMaxHeaderListSize, Val: 262144},
}

func newPushingServer(t *testing.T, goAwayEvery int) *rawH2Server {
	srv := newRawH2Server(t)
	srv.Settings = []xhttp2.Setting{{ID: xhttp2.SettingMaxConcurrentStreams, Val: 100}}
	srv.OnRequest = func(c *rawH2Conn, id uint32, n int) {
		if c.clientPushOK && !c.goingAway {
			c.push(id, "/app.js", "console.log('pushed')")
		}
	}
	srv.AfterResponse = func(c *rawH2Conn, id uint32, n int) {
		if c.served%goAwayEvery == 0 {
			c.goAway(id, 20*time.Millisecond)
		}
	}
	srv.start()
	return srv
}

func TestH2ConcurrentPushGoAwayAndClose(t *testing.T) {
	const (
		rounds      = 100
		concurrency = 16
	)
	srvA := newPushingServer(t, 7)
	srvB := newPushingServer(t, 5)
	c := C().EnableInsecureSkipVerify().SetTimeout(20 * time.Second).
		SetHTTP2SettingsFrame(pushEnabledProfile...)

	// Active closes from the client side, concurrently with everything.
	stop := make(chan struct{})
	closerDone := make(chan struct{})
	go func() {
		defer close(closerDone)
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
				c.CloseIdleConnections()
			}
		}
	}()

	var mu sync.Mutex
	var failures []string
	succeeded := 0
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		for g := 0; g < concurrency; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				url := srvA.URL()
				if g%2 == 1 {
					url = srvB.URL()
				}
				r := c.R()
				earlyClose := g%4 == 3
				if earlyClose {
					r.DisableAutoReadResponse()
				}
				resp, err := r.Get(url)
				if err == nil && earlyClose {
					// Abandon the body without reading it.
					err = resp.Body.Close()
				} else if err == nil && resp.StatusCode != http.StatusOK {
					err = fmt.Errorf("status %d", resp.StatusCode)
				}
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failures = append(failures, err.Error())
				} else {
					succeeded++
				}
			}(g)
		}
		wg.Wait()
	}
	close(stop)
	<-closerDone

	if len(failures) > 0 {
		t.Fatalf("%d of %d requests failed, e.g.: %s", len(failures), rounds*concurrency,
			strings.Join(failures[:min(5, len(failures))], " | "))
	}
	for _, srv := range []*rawH2Server{srvA, srvB} {
		if v := srv.Violations(); len(v) != 0 {
			t.Fatalf("protocol violations: %v", v)
		}
		srv.mu.Lock()
		pushes, reset := srv.pushes, srv.pushesReset
		srv.mu.Unlock()
		if pushes == 0 || reset == 0 {
			t.Fatalf("expected pushes to be promised and refused, got %d promised, %d reset", pushes, reset)
		}
	}
	t.Logf("%d requests succeeded; server A promised %d pushes, server B %d", succeeded, srvA.pushes, srvB.pushes)
}

// With push disabled in the client's SETTINGS (the default, and Chrome
// profiles), a PUSH_PROMISE is still a connection error, as required by
// RFC 9113.
func TestH2PushPromiseWhenDisabledIsConnError(t *testing.T) {
	srv := newRawH2Server(t)
	srv.OnRequest = func(c *rawH2Conn, id uint32, n int) {
		c.push(id, "/app.js", "x") // ignores the client's ENABLE_PUSH=0
	}
	srv.start()
	c := C().EnableInsecureSkipVerify().SetTimeout(5 * time.Second)
	resp, err := c.R().DisableAutoReadResponse().Get(srv.URL())
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "PROTOCOL_ERROR") {
		t.Fatalf("got %v, want a PROTOCOL_ERROR connection error", err)
	}
}

// A refused PUSH_PROMISE must still be HPACK-decoded, including a header
// block continued in CONTINUATION frames: the server's encoder indexes its
// fields and later responses refer to them.
func TestH2PushPromiseKeepsHPACKInSync(t *testing.T) {
	srv := newRawH2Server(t)
	srv.ExtraResponseHeaders = []string{"x-push-marker", "pushed-value"}
	srv.OnRequest = func(c *rawH2Conn, id uint32, n int) {
		if c.clientPushOK {
			c.pushSplit(id, "/style.css", "x-push-marker", "pushed-value")
		}
	}
	srv.start()
	c := C().EnableInsecureSkipVerify().SetTimeout(5 * time.Second).SetHTTP2SettingsFrame(pushEnabledProfile...)
	for i := 0; i < 3; i++ {
		resp, err := c.R().Get(srv.URL())
		if err != nil {
			t.Fatalf("request %d: %v (violations: %v)", i, err, srv.Violations())
		}
		if got := resp.Header.Get("X-Push-Marker"); got != "pushed-value" {
			t.Fatalf("request %d: x-push-marker = %q, HPACK state out of sync", i, got)
		}
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.pushes != 3 || srv.pushesReset != 3 {
		t.Fatalf("pushes promised %d, reset %d; want 3 and 3", srv.pushes, srv.pushesReset)
	}
}
