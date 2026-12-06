package compress

import (
	"io"
	"io/fs"
	"strings"
	"sync"
	"sync/atomic"
)

// CompressReader is a response body that decompresses its underlying body.
type CompressReader interface {
	io.ReadCloser
	GetUnderlyingBody() io.ReadCloser
	SetUnderlyingBody(body io.ReadCloser)
}

// Normalize returns the content coding to decode, given the values of a
// response's Content-Encoding header fields, and whether there is exactly
// one coding to decode and it is supported (gzip, deflate, br, zstd).
// Codings are case-insensitive, "x-gzip" is an alias of gzip (RFC 9110,
// 8.4.1.3) and "identity" is ignored. In every other case (no coding,
// stacked codings, an unsupported coding) ok is false, and the body and its
// headers must be left untouched.
func Normalize(values []string) (coding string, ok bool) {
	for _, v := range values {
		for _, c := range strings.Split(v, ",") {
			c = strings.ToLower(strings.TrimSpace(c))
			switch c {
			case "", "identity":
				continue
			case "x-gzip":
				c = "gzip"
			case "gzip", "deflate", "br", "zstd":
			default:
				return "", false
			}
			if coding != "" {
				return "", false // stacked codings are not decoded
			}
			coding = c
		}
	}
	return coding, coding != ""
}

// NewCompressReader returns a reader that decodes body according to
// contentEncoding, or nil if that is not a single supported coding (see
// Normalize).
func NewCompressReader(body io.ReadCloser, contentEncoding string) CompressReader {
	coding, ok := Normalize([]string{contentEncoding})
	if !ok {
		return nil
	}
	switch coding {
	case "gzip":
		return NewGzipReader(body)
	case "deflate":
		return NewDeflateReader(body)
	case "br":
		return NewBrotliReader(body)
	case "zstd":
		return NewZstdReader(body)
	}
	return nil
}

// newDecoderFunc creates a decompressor reading from src. release, if not
// nil, frees the decompressor's resources.
type newDecoderFunc func(src io.Reader) (dec io.Reader, release func(), err error)

// reader is the implementation shared by the decompressing readers.
//
// The decompressor is created lazily by the first Read, so nothing blocks
// before the caller starts reading, and the underlying body can still be
// replaced (SetUnderlyingBody) until then. Reads return as soon as the
// decompressor yields data: none of the decompressors reads ahead, so a
// streamed response is delivered chunk by chunk.
//
// Read follows the io.Reader contract (one caller at a time), but Close may
// be called concurrently, typically to interrupt a Read blocked waiting for
// the server: Close only marks the reader closed and closes the underlying
// body, which makes the blocked Read return. The decompressor is only ever
// touched by Read, which releases it once it is no longer needed.
type reader struct {
	Body io.ReadCloser // underlying response body

	newDecoder newDecoderFunc
	dec        io.Reader
	release    func()
	err        error // sticky read error

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (r *reader) Read(p []byte) (n int, err error) {
	if r.closed.Load() {
		r.releaseDecoder()
		return 0, fs.ErrClosed
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.dec == nil {
		r.dec, r.release, err = r.newDecoder(r.Body)
		if err != nil {
			return 0, r.fail(err)
		}
	}
	n, err = r.dec.Read(p)
	if err != nil {
		err = r.fail(err)
	}
	return n, err
}

// fail makes err sticky and releases the decompressor.
func (r *reader) fail(err error) error {
	if r.closed.Load() {
		err = fs.ErrClosed
	}
	r.err = err
	r.releaseDecoder()
	return err
}

func (r *reader) releaseDecoder() {
	if r.release != nil {
		r.release()
		r.release = nil
	}
}

// Close closes the underlying body, which also interrupts a concurrent Read
// blocked on it. Subsequent Reads return fs.ErrClosed.
func (r *reader) Close() error {
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		r.closeErr = r.Body.Close()
	})
	return r.closeErr
}

func (r *reader) GetUnderlyingBody() io.ReadCloser {
	return r.Body
}

func (r *reader) SetUnderlyingBody(body io.ReadCloser) {
	r.Body = body
}

// eofReader is the decoder of an empty body.
type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }
