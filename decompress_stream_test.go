package req

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// R6: response decompression must stream (each flushed chunk readable as
// plaintext as soon as it arrives), Close in the middle of a body must
// return quickly and release the stream/connection, Close must interrupt a
// Read blocked in another goroutine, and headers must only be rewritten when
// the body is actually decoded.

type flushWriter interface {
	io.WriteCloser
	Flush() error
}

func newEncoder(t *testing.T, enc string, w io.Writer) flushWriter {
	switch enc {
	case "gzip":
		return gzip.NewWriter(w)
	case "deflate": // zlib framing, which is what servers send for "deflate"
		return zlib.NewWriter(w)
	case "br":
		return brotli.NewWriter(w)
	case "zstd":
		zw, err := zstd.NewWriter(w)
		if err != nil {
			t.Fatal(err)
		}
		return zw
	}
	t.Fatalf("unknown encoding %q", enc)
	return nil
}

func compressString(t *testing.T, enc, s string) []byte {
	var buf bytes.Buffer
	w := newEncoder(t, enc, &buf)
	io.WriteString(w, s)
	w.Close()
	return buf.Bytes()
}

// streamingServer serves /stream: it sends the first event compressed and
// flushed, then blocks until the client goes away (or release is closed).
// canceled receives a value when the handler sees its request canceled.
type streamingServer struct {
	*httptest.Server
	canceled chan string // remote address of the canceled request
	release  chan struct{}
}

const firstEvent = "data: event-1\n\n"

func newStreamingServer(t *testing.T, enc string, h2 bool) *streamingServer {
	s := &streamingServer{canceled: make(chan string, 8), release: make(chan struct{})}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" {
			fmt.Fprint(w, r.RemoteAddr)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", enc)
		ew := newEncoder(t, enc, w)
		io.WriteString(ew, firstEvent)
		ew.Flush()
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			s.canceled <- r.RemoteAddr
		case <-s.release:
			io.WriteString(ew, "data: event-2\n\n")
			ew.Close()
		}
	}))
	s.EnableHTTP2 = h2
	s.StartTLS()
	t.Cleanup(func() {
		close(s.release)
		s.Close()
	})
	return s
}

func streamingClient() *Client {
	return C().EnableInsecureSkipVerify().SetTimeout(0).EnableAutoDecompress().DisableAutoReadResponse()
}

// readWithin reads exactly n bytes from r or fails after timeout.
func readWithin(t *testing.T, r io.Reader, n int, timeout time.Duration) string {
	t.Helper()
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, n)
		_, err := io.ReadFull(r, buf)
		ch <- result{buf, err}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("read: %v", res.err)
		}
		return string(res.b)
	case <-time.After(timeout):
		t.Fatalf("first chunk not readable within %v: the decoder waits for more data", timeout)
	}
	return ""
}

var encodings = []string{"gzip", "deflate", "br", "zstd"}

func TestDecompressStreamingAndEarlyClose(t *testing.T) {
	for _, enc := range encodings {
		for _, h2 := range []bool{false, true} {
			name := enc + "/h1"
			if h2 {
				name = enc + "/h2"
			}
			t.Run(name, func(t *testing.T) {
				srv := newStreamingServer(t, enc, h2)
				c := streamingClient()
				resp, err := c.R().Get(srv.URL + "/stream")
				if err != nil {
					t.Fatal(err)
				}
				if got := resp.Header.Get("Content-Encoding"); got != "" {
					t.Fatalf("Content-Encoding %q left on a decoded body", got)
				}
				if resp.Header.Get("Content-Length") != "" || resp.ContentLength != -1 || !resp.Uncompressed {
					t.Fatalf("decoded body: Content-Length %q, ContentLength %d, Uncompressed %v",
						resp.Header.Get("Content-Length"), resp.ContentLength, resp.Uncompressed)
				}
				if got := readWithin(t, resp.Body, len(firstEvent), 2*time.Second); got != firstEvent {
					t.Fatalf("first chunk %q, want %q", got, firstEvent)
				}

				start := time.Now()
				closed := make(chan error, 1)
				go func() { closed <- resp.Body.Close() }()
				select {
				case <-closed:
					if d := time.Since(start); d > 100*time.Millisecond {
						t.Fatalf("Close took %v", d)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Close in the middle of the body blocked")
				}

				// The stream (h2) or connection (h1) is released: the
				// server sees the request go away.
				var streamAddr string
				select {
				case streamAddr = <-srv.canceled:
				case <-time.After(2 * time.Second):
					t.Fatal("server never saw the abandoned response being released")
				}
				// And the client keeps working; over HTTP/2 the same
				// connection is reused.
				resp3, err := c.R().Get(srv.URL + "/plain")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp3.Body)
				resp3.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if h2 && string(body) != streamAddr {
					t.Fatalf("HTTP/2 connection not reused after Close: stream came from %s, next request from %s", streamAddr, body)
				}
			})
		}
	}
}

func TestDecompressCloseInterruptsBlockedRead(t *testing.T) {
	for _, enc := range encodings {
		for _, h2 := range []bool{false, true} {
			name := enc + "/h1"
			if h2 {
				name = enc + "/h2"
			}
			t.Run(name, func(t *testing.T) {
				srv := newStreamingServer(t, enc, h2)
				resp, err := streamingClient().R().Get(srv.URL + "/stream")
				if err != nil {
					t.Fatal(err)
				}
				readWithin(t, resp.Body, len(firstEvent), 2*time.Second)
				readErr := make(chan error, 1)
				go func() {
					_, err := resp.Body.Read(make([]byte, 64)) // blocks: the server sends nothing more
					readErr <- err
				}()
				time.Sleep(50 * time.Millisecond)
				resp.Body.Close()
				select {
				case err := <-readErr:
					if err == nil {
						t.Fatal("blocked Read returned no error after Close")
					}
				case <-time.After(time.Second):
					t.Fatal("Close did not interrupt the blocked Read")
				}
			})
		}
	}
}

func TestDecompressHeaderHandling(t *testing.T) {
	payload := strings.Repeat("plaintext ", 50)
	gz := compressString(t, "gzip", payload)
	cases := []struct {
		name         string
		encoding     string // Content-Encoding sent by the server ("" = none)
		body         []byte
		wantBody     []byte
		wantEncoding string // Content-Encoding left on the response
		wantLength   int64
	}{
		{"undeclared-gzip-bytes", "", gz, gz, "", int64(len(gz))},
		{"unknown-coding", "x-custom", []byte("opaque"), []byte("opaque"), "x-custom", 6},
		{"identity", "identity", []byte(payload), []byte(payload), "identity", int64(len(payload))},
		{"uppercase-gzip", "GZIP", gz, []byte(payload), "", -1},
		{"x-gzip", "x-gzip", gz, []byte(payload), "", -1},
		{"stacked-unsupported", "gzip, x-custom", gz, gz, "gzip, x-custom", int64(len(gz))},
	}
	for _, h2 := range []bool{false, true} {
		for _, tc := range cases {
			name := tc.name + "/h1"
			if h2 {
				name = tc.name + "/h2"
			}
			t.Run(name, func(t *testing.T) {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tc.encoding != "" {
						w.Header().Set("Content-Encoding", tc.encoding)
					}
					w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)))
					w.Write(tc.body)
				}))
				srv.EnableHTTP2 = h2
				srv.StartTLS()
				defer srv.Close()
				c := C().EnableInsecureSkipVerify().EnableAutoDecompress().SetCommonHeader("Accept-Encoding", "gzip, deflate, br, zstd")
				var resp *Response
				var err error
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Fatalf("panic: %v", r)
						}
					}()
					resp, err = c.R().Get(srv.URL)
				}()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(resp.Bytes(), tc.wantBody) {
					t.Fatalf("body %q, want %q", resp.Bytes(), tc.wantBody)
				}
				if got := resp.Header.Get("Content-Encoding"); got != tc.wantEncoding {
					t.Fatalf("Content-Encoding %q, want %q", got, tc.wantEncoding)
				}
				if resp.ContentLength != tc.wantLength {
					t.Fatalf("ContentLength %d, want %d", resp.ContentLength, tc.wantLength)
				}
				if tc.wantLength >= 0 && resp.Header.Get("Content-Length") != fmt.Sprint(tc.wantLength) {
					t.Fatalf("Content-Length header %q, want %d", resp.Header.Get("Content-Length"), tc.wantLength)
				}
			})
		}
	}
}

// The caller may announce its own Accept-Encoding and decode the body
// itself: without EnableAutoDecompress the body and headers are untouched.
func TestDecompressLeftToCaller(t *testing.T) {
	payload := strings.Repeat("abc", 100)
	for _, enc := range encodings {
		t.Run(enc, func(t *testing.T) {
			body := compressString(t, enc, payload)
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", enc)
				w.Write(body)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			resp, err := C().EnableInsecureSkipVerify().R().SetHeader("Accept-Encoding", "gzip, deflate, br, zstd").Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(resp.Bytes(), body) || resp.Header.Get("Content-Encoding") != enc {
				t.Fatalf("body/header changed: Content-Encoding %q", resp.Header.Get("Content-Encoding"))
			}
		})
	}
}
