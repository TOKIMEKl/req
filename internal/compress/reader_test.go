package compress

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"io"
	"io/fs"
	"runtime"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		values []string
		coding string
		ok     bool
	}{
		{nil, "", false},
		{[]string{""}, "", false},
		{[]string{"identity"}, "", false},
		{[]string{"gzip"}, "gzip", true},
		{[]string{"GZIP"}, "gzip", true},
		{[]string{" x-gzip "}, "gzip", true},
		{[]string{"deflate"}, "deflate", true},
		{[]string{"br"}, "br", true},
		{[]string{"zstd"}, "zstd", true},
		{[]string{"identity, br"}, "br", true},
		{[]string{"gzip, br"}, "", false},       // stacked
		{[]string{"gzip", "br"}, "", false},     // stacked, two fields
		{[]string{"compress"}, "", false},       // unsupported
		{[]string{"gzip, x-custom"}, "", false}, // partly unsupported
	}
	for _, tc := range cases {
		coding, ok := Normalize(tc.values)
		if coding != tc.coding || ok != tc.ok {
			t.Errorf("Normalize(%q) = %q, %v; want %q, %v", tc.values, coding, ok, tc.coding, tc.ok)
		}
	}
}

func TestDeflateReaderZlibAndRaw(t *testing.T) {
	const text = "deflate content coding, zlib or raw"
	var zb, rb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	io.WriteString(zw, text)
	zw.Close()
	fw, _ := flate.NewWriter(&rb, flate.DefaultCompression)
	io.WriteString(fw, text)
	fw.Close()
	for name, data := range map[string][]byte{"zlib": zb.Bytes(), "raw": rb.Bytes(), "empty": nil} {
		out, err := io.ReadAll(NewDeflateReader(io.NopCloser(bytes.NewReader(data))))
		want := text
		if name == "empty" {
			want = ""
		}
		if err != nil || string(out) != want {
			t.Errorf("%s: got %q, %v", name, out, err)
		}
	}
}

// pipeBody is a response body whose Close unblocks a pending Read.
type pipeBody struct {
	*io.PipeReader
}

func TestCloseInterruptsBlockedRead(t *testing.T) {
	for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(enc, func(t *testing.T) {
			pr, pw := io.Pipe()
			defer pw.Close()
			r := NewCompressReader(pipeBody{pr}, enc)
			errc := make(chan error, 1)
			go func() {
				_, err := r.Read(make([]byte, 16)) // blocks: nothing is written
				errc <- err
			}()
			time.Sleep(20 * time.Millisecond)
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-errc:
				if !errors.Is(err, fs.ErrClosed) {
					t.Fatalf("interrupted Read returned %v, want fs.ErrClosed", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Close did not interrupt the blocked Read")
			}
			if _, err := r.Read(make([]byte, 1)); !errors.Is(err, fs.ErrClosed) {
				t.Fatalf("Read after Close returned %v", err)
			}
		})
	}
}

func TestZstdReaderNoBackgroundGoroutines(t *testing.T) {
	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	zw.Write(bytes.Repeat([]byte("zstd "), 1000))
	zw.Close()
	before := runtime.NumGoroutine()
	r := NewZstdReader(io.NopCloser(bytes.NewReader(buf.Bytes())))
	if _, err := r.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("zstd reader started %d goroutines", n-before)
	}
	r.Close()
}
