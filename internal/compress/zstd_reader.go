package compress

import (
	"io"

	"github.com/klauspost/compress/zstd"
)

// ZstdReader decodes the "zstd" content coding.
type ZstdReader struct {
	reader
}

func NewZstdReader(body io.ReadCloser) *ZstdReader {
	return &ZstdReader{reader{Body: body, newDecoder: newZstdDecoder}}
}

func newZstdDecoder(src io.Reader) (io.Reader, func(), error) {
	// Decode synchronously. The default (concurrent) decoder reads ahead
	// from the body in background goroutines and its Close waits for them,
	// so closing a streamed response blocked for as long as the server sent
	// nothing, and the goroutines kept the body busy.
	zr, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, nil, err
	}
	return zr, zr.Close, nil
}
