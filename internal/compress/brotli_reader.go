package compress

import (
	"io"

	"github.com/andybalholm/brotli"
)

// BrotliReader decodes the "br" content coding.
type BrotliReader struct {
	reader
}

func NewBrotliReader(body io.ReadCloser) *BrotliReader {
	return &BrotliReader{reader{Body: body, newDecoder: newBrotliDecoder}}
}

func newBrotliDecoder(src io.Reader) (io.Reader, func(), error) {
	return brotli.NewReader(src), nil, nil
}
