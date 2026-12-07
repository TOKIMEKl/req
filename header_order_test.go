package req

import (
	"bufio"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Integration: header order can be set per client and per request, the
// request's order wins, and the order control keys never reach the wire.

// rawHTTP1Server answers every request with its request head, verbatim.
func rawHTTP1Server(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				var head strings.Builder
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
					head.WriteString(line)
				}
				body := head.String()
				c.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body))
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// headerNames returns the lower-case header names of a raw HTTP/1.1 head.
func headerNames(head string) []string {
	var names []string
	for _, line := range strings.Split(strings.TrimSpace(head), "\r\n")[1:] {
		if i := strings.IndexByte(line, ':'); i > 0 {
			names = append(names, strings.ToLower(line[:i]))
		}
	}
	return names
}

func TestHeaderOrderHTTP1(t *testing.T) {
	url := rawHTTP1Server(t)
	common := []string{"host", "accept", "user-agent", "x-b", "x-a"}
	c := C().SetCommonHeaderOrder("x-a", "host"). // replaced by the next call
							SetCommonHeaderOrder(common...)
	newReq := func() *Request {
		return c.R().SetHeaders(map[string]string{"X-A": "1", "X-B": "2", "Accept": "*/*", "X-Unlisted-Z": "z", "X-Unlisted-Y": "y"})
	}

	resp, err := newReq().Get(url)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"host", "accept", "user-agent", "x-b", "x-a", "accept-encoding", "x-unlisted-y", "x-unlisted-z"}
	if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("common order: got %v, want %v", got, want)
	}

	// The request's order wins over the client's.
	resp, err = newReq().SetHeaderOrder("x-a", "x-b", "user-agent", "accept", "host").Get(url)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"x-a", "x-b", "user-agent", "accept", "host", "accept-encoding", "x-unlisted-y", "x-unlisted-z"}
	if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("request order: got %v, want %v", got, want)
	}
	if strings.Contains(strings.ToLower(resp.String()), "order__") {
		t.Fatalf("order control key on the wire:\n%s", resp.String())
	}
}

func TestHeaderOrderHTTP2(t *testing.T) {
	srv := newRawH2Server(t)
	var mu sync.Mutex
	var seen [][]hpack.HeaderField
	srv.OnHeaders = func(f []hpack.HeaderField) {
		mu.Lock()
		seen = append(seen, f)
		mu.Unlock()
	}
	srv.start()
	c := C().EnableInsecureSkipVerify().
		SetCommonPseudoHeaderOrder(":method", ":authority", ":scheme", ":path").
		SetCommonHeaderOrder("accept", "user-agent", "x-b", "x-a")
	newReq := func() *Request {
		return c.R().SetHeaders(map[string]string{"X-A": "1", "X-B": "2", "Accept": "*/*", "X-Unlisted": "u"})
	}
	if _, err := newReq().Get(srv.URL()); err != nil {
		t.Fatal(err)
	}
	if _, err := newReq().
		SetPseudoHeaderOrder(":path", ":scheme", ":authority", ":method").
		SetHeaderOrder("x-a", "x-b", "user-agent", "accept").Get(srv.URL()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("server saw %d requests", len(seen))
	}
	names := func(fs []hpack.HeaderField) []string {
		var n []string
		for _, f := range fs {
			if strings.Contains(f.Name, "order__") {
				t.Fatalf("order control key on the wire: %v", fs)
			}
			n = append(n, f.Name)
		}
		return n
	}
	want := []string{":method", ":authority", ":scheme", ":path", "accept", "user-agent", "x-b", "x-a", "accept-encoding", "x-unlisted"}
	if got := names(seen[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("common order: got %v, want %v", got, want)
	}
	want = []string{":path", ":scheme", ":authority", ":method", "x-a", "x-b", "user-agent", "accept", "accept-encoding", "x-unlisted"}
	if got := names(seen[1]); !reflect.DeepEqual(got, want) {
		t.Fatalf("request order: got %v, want %v", got, want)
	}
}

// relay-core drives the Transport directly with net/http requests.
func TestHeaderOrderTransportOnly(t *testing.T) {
	url := rawHTTP1Server(t)
	tr := T().SetCommonHeaderOrder("host", "user-agent", "x-first")
	hc := &http.Client{Transport: tr}
	get := func(order []string) []string {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("X-First", "1")
		req.Header.Set("User-Agent", "ua")
		if order != nil {
			req.Header[HeaderOderKey] = order
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b strings.Builder
		bufio.NewReader(resp.Body).WriteTo(&b)
		return headerNames(b.String())
	}
	if got, want := get(nil), []string{"host", "user-agent", "x-first", "accept-encoding"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("transport order: got %v, want %v", got, want)
	}
	if got, want := get([]string{"x-first", "user-agent", "host"}), []string{"x-first", "user-agent", "host", "accept-encoding"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("request order: got %v, want %v", got, want)
	}
}

// Host is the first header line of an HTTP/1.1 request unless the order
// positions it explicitly. Orders that do not mention it (typically taken
// from an HTTP/2 capture, where :authority replaces Host) must not push it
// behind every listed header: no browser does that, and it was not the case
// before unlisted headers were sorted deterministically.
func TestHeaderOrderHTTP1HostFirstWhenUnlisted(t *testing.T) {
	url := rawHTTP1Server(t)
	hdrs := map[string]string{"X-A": "1", "X-B": "2", "Accept": "*/*", "X-Unlisted": "u"}

	// Client-level order.
	c := C().SetProxy(nil).SetCommonHeaderOrder("user-agent", "accept", "x-b", "x-a")
	resp, err := c.R().SetHeaders(hdrs).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"host", "user-agent", "accept", "x-b", "x-a", "accept-encoding", "x-unlisted"}
	if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("common order: got %v, want %v", got, want)
	}

	// Request-level order, with a body (Content-Length is unlisted too and
	// keeps its place among the other unlisted headers).
	resp, err = c.R().SetHeaders(hdrs).SetHeaderOrder("x-a", "x-b").SetBody("hello").Post(url)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"host", "x-a", "x-b", "accept", "accept-encoding", "content-length", "content-type", "user-agent", "x-unlisted"}
	if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("request order: got %v, want %v", got, want)
	}

	// Listing Host still positions it, anywhere.
	resp, err = c.R().SetHeaders(hdrs).SetHeaderOrder("x-a", "HOST", "x-b").Get(url)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"x-a", "host", "x-b", "accept", "accept-encoding", "user-agent", "x-unlisted"}
	if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("listed host: got %v, want %v", got, want)
	}

	// The Transport alone, driven with net/http requests.
	hc := &http.Client{Transport: T().SetProxy(nil).SetCommonHeaderOrder("x-first", "user-agent")}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-First", "1")
	req.Header.Set("User-Agent", "ua")
	hresp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer hresp.Body.Close()
	var b strings.Builder
	bufio.NewReader(hresp.Body).WriteTo(&b)
	want = []string{"host", "x-first", "user-agent", "accept-encoding"}
	if got := headerNames(b.String()); !reflect.DeepEqual(got, want) {
		t.Fatalf("transport order: got %v, want %v", got, want)
	}
}

// The built-in browser profiles keep Host first when they fall back to
// HTTP/1.1, whether their header order lists it (Chrome) or not (Firefox,
// Safari), followed by the profile's headers in the profile's order.
func TestImpersonateHTTP1HostFirst(t *testing.T) {
	url := rawHTTP1Server(t)
	for _, tc := range []struct {
		name        string
		impersonate func(*Client) *Client
		order       []string
		headers     map[string]string
	}{
		{"chrome", (*Client).ImpersonateChrome, chromeHeaderOrder, chromeHeaders},
		{"firefox", (*Client).ImpersonateFirefox, firefoxHeaderOrder, firefoxHeaders},
		{"safari", (*Client).ImpersonateSafari, safariHeaderOrder, safariHeaders},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.impersonate(C().SetProxy(nil))
			resp, err := c.R().Get(url)
			if err != nil {
				t.Fatal(err)
			}
			// What must be sent, independently of what arrived: Host, then
			// the profile's own headers and the Accept-Encoding that the
			// transport adds, in the profile's order.
			sent := map[string]bool{"accept-encoding": true}
			for name := range tc.headers {
				sent[strings.ToLower(name)] = true
			}
			want := []string{"host"}
			for _, name := range tc.order {
				if name != "host" && sent[name] {
					want = append(want, name)
				}
			}
			if len(want) != len(sent)+1 {
				t.Fatalf("the profile's header order %v does not list all of its headers", tc.order)
			}
			if got := headerNames(resp.String()); !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}
