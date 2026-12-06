package compress

import (
	"compress/gzip"
	"io"
)

// GzipReader wraps a response body so it can lazily
// call gzip.NewReader on the first call to Read
type GzipReader struct {
	reader
}

func NewGzipReader(body io.ReadCloser) *GzipReader {
	return &GzipReader{reader{Body: body, newDecoder: newGzipDecoder}}
}

func newGzipDecoder(src io.Reader) (io.Reader, func(), error) {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return nil, nil, err
	}
	return zr, nil, nil
}
