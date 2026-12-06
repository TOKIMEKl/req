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
