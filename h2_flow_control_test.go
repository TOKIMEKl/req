package req

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/imroc/req/v3/http2"
	xhttp2 "golang.org/x/net/http2"
)

// R3: what the client announces in SETTINGS / WINDOW_UPDATE and what the
// server announces must match what the client actually accounts for: large
// request bodies under a small server window must neither stall nor
// overrun the window, and the client must accept everything it allowed the
// server to send.

const uploadSize = 1 << 20

func countingUploadHandler(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprint(w, n)
}

// newSmallWindowH2Server starts an httptest HTTP/2 server (golang.org/x/net
// /http2, which enforces flow control from the first DATA frame) announcing
// SETTINGS_INITIAL_WINDOW_SIZE = window.
func newSmallWindowH2Server(t *testing.T, window int32) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(countingUploadHandler))
	if err := xhttp2.ConfigureServer(ts.Config, &xhttp2.Server{MaxUploadBufferPerStream: window}); err != nil {
		t.Fatal(err)
	}
	ts.TLS = ts.Config.TLSConfig
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

var chromeLikeSettings = []http2.Setting{
	{ID: http2.SettingHeaderTableSize, Val: 65536},
	{ID: http2.SettingEnablePush, Val: 0},
	{ID: http2.SettingInitialWindowSize, Val: 6291456},
	{ID: http2.SettingMaxHeaderListSize, Val: 262144},
}

func TestH2UploadToSmallStreamWindow(t *testing.T) {
	srv := newSmallWindowH2Server(t, 1024)
	body := bytes.Repeat([]byte("x"), uploadSize)
	for _, profile := range []string{"default", "chrome-like"} {
		t.Run(profile, func(t *testing.T) {
			// A fresh client (and connection) every time: the first
			// request on a new connection is where the client may not
			// have seen the server's SETTINGS yet.
			for i := 0; i < 10; i++ {
				c := C().EnableInsecureSkipVerify().SetTimeout(15 * time.Second)
				if profile == "chrome-like" {
					c.SetHTTP2SettingsFrame(chromeLikeSettings...).SetHTTP2ConnectionFlow(15663105)
				}
				resp, err := c.R().SetBody(body).Post(srv.URL)
				if err != nil {
					t.Fatalf("iteration %d: %v", i, err)
				}
				if resp.Proto != "HTTP/2.0" || resp.StatusCode != http.StatusOK || resp.String() != strconv.Itoa(uploadSize) {
					t.Fatalf("iteration %d: proto %s status %d body %q", i, resp.Proto, resp.StatusCode, resp.String())
				}
				c.CloseIdleConnections()
			}
		})
	}
}

func TestH2UploadStrictWindowAccounting(t *testing.T) {
	body := bytes.Repeat([]byte("y"), uploadSize)
	cases := []struct {
		name     string
		server   []xhttp2.Setting
		delay    time.Duration
		settings []http2.Setting // client profile; nil = defaults
	}{
		{"window-1024", []xhttp2.Setting{{ID: xhttp2.SettingInitialWindowSize, Val: 1024}}, 0, nil},
		{"window-1024/late-settings", []xhttp2.Setting{{ID: xhttp2.SettingInitialWindowSize, Val: 1024}}, 30 * time.Millisecond, nil},
		{"window-1024/chrome-like", []xhttp2.Setting{{ID: xhttp2.SettingInitialWindowSize, Val: 1024}}, 0, chromeLikeSettings},
		// The client announcing that it can *receive* large frames must
		// not make it *send* frames larger than the server's limit (16384
		// when the server does not announce SETTINGS_MAX_FRAME_SIZE).
		{"client-max-frame-size", []xhttp2.Setting{{ID: xhttp2.SettingInitialWindowSize, Val: 1 << 20}}, 0,
			[]http2.Setting{{ID: http2.SettingMaxFrameSize, Val: 1<<24 - 1}, {ID: http2.SettingInitialWindowSize, Val: 1 << 20}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newRawH2Server(t)
			srv.Settings = tc.server
			srv.SettingsDelay = tc.delay
			srv.ConnWindowUpdate = 1 << 20
			srv.start()
			c := C().EnableInsecureSkipVerify().SetTimeout(15 * time.Second)
			if tc.settings != nil {
				c.SetHTTP2SettingsFrame(tc.settings...)
			}
			for i := 0; i < 2; i++ {
				resp, err := c.R().SetBody(body).Post(srv.URL())
				if err != nil {
					t.Fatalf("request %d: %v (violations: %v)", i, err, srv.Violations())
				}
				if resp.String() != strconv.Itoa(uploadSize) {
					t.Fatalf("request %d: server received %q bytes", i, resp.String())
				}
			}
			if v := srv.Violations(); len(v) != 0 {
				t.Fatalf("flow control violations: %s", strings.Join(v, "; "))
			}
		})
	}
}

// The client announces a 6 MiB stream window (like Chrome) and reads the
// body slowly: everything the server sends within that window must be
// accepted instead of tearing the connection down with FLOW_CONTROL_ERROR.
func TestH2ReceiveWindowFollowsAdvertisedSettings(t *testing.T) {
	const size = 6 << 20
	payload := bytes.Repeat([]byte("z"), size)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(payload)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c := C().EnableInsecureSkipVerify().SetTimeout(15 * time.Second).
		SetHTTP2SettingsFrame(chromeLikeSettings...).SetHTTP2ConnectionFlow(15663105).
		DisableAutoReadResponse()
	resp, err := c.R().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	time.Sleep(300 * time.Millisecond) // a slow reader: let the server fill the window
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read after %d bytes: %v", len(got), err)
	}
	if len(got) != size {
		t.Fatalf("read %d bytes, want %d", len(got), size)
	}
}

// The server limits the client's HPACK dynamic table with
// SETTINGS_HEADER_TABLE_SIZE; the client's encoder must respect it.
func TestH2HonorsPeerHeaderTableSize(t *testing.T) {
	srv := newRawH2Server(t)
	srv.Settings = []xhttp2.Setting{{ID: xhttp2.SettingHeaderTableSize, Val: 0}}
	srv.start()
	c := C().EnableInsecureSkipVerify().SetTimeout(10 * time.Second)
	for i := 0; i < 3; i++ {
		resp, err := c.R().SetHeader("X-Repeated", strings.Repeat("v", 100)).Get(srv.URL())
		if err != nil {
			t.Fatalf("request %d: %v (violations: %v)", i, err, srv.Violations())
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	if v := srv.Violations(); len(v) != 0 {
		t.Fatalf("violations: %s", strings.Join(v, "; "))
	}
}

// An out-of-range SETTINGS_MAX_FRAME_SIZE from the server is a protocol
// error. Accepting it (e.g. 0) made the writers loop forever on empty
// frames.
func TestH2RejectsInvalidPeerMaxFrameSize(t *testing.T) {
	srv := newRawH2Server(t)
	srv.Settings = []xhttp2.Setting{{ID: xhttp2.SettingMaxFrameSize, Val: 0}}
	srv.ReadMaxFrameSize = 16384
	srv.SettingsDelay = 20 * time.Millisecond
	srv.start()
	c := C().EnableInsecureSkipVerify().SetTimeout(10 * time.Second)
	errc := make(chan error, 1)
	go func() {
		_, err := c.R().SetBody(bytes.Repeat([]byte("a"), 256<<10)).Post(srv.URL())
		errc <- err
	}()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected the connection to fail on SETTINGS_MAX_FRAME_SIZE=0")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("client hung on SETTINGS_MAX_FRAME_SIZE=0")
	}
}
