package compress

import (
	"bufio"
	"compress/flate"
	"compress/zlib"
	"io"
)

// DeflateReader decodes the "deflate" content coding. Per RFC 9110 that is
// the zlib format (RFC 1950), which is what most servers send, but some send
// raw deflate data (RFC 1951); like browsers, both are accepted.
type DeflateReader struct {
	reader
}

func NewDeflateReader(body io.ReadCloser) *DeflateReader {
	return &DeflateReader{reader{Body: body, newDecoder: newDeflateDecoder}}
}

func newDeflateDecoder(src io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReader(src)
	hdr, err := br.Peek(2)
	switch {
	case len(hdr) == 0 && err == io.EOF:
		return eofReader{}, nil, nil
	case len(hdr) == 2 && isZlibHeader(hdr):
		zr, err := zlib.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return zr, func() { zr.Close() }, nil
	}
	fr := flate.NewReader(br)
	return fr, func() { fr.Close() }, nil
}

// isZlibHeader reports whether h starts a zlib stream (RFC 1950): the
// compression method is 8 (deflate) with a window of at most 32 KiB, and
// CMF*256+FLG is a multiple of 31.
func isZlibHeader(h []byte) bool {
	return h[0]&0x0f == 8 && h[0]>>4 <= 7 && (uint16(h[0])<<8|uint16(h[1]))%31 == 0
}
