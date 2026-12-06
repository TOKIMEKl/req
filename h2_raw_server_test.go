package req

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	xhttp2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// rawH2Server is a minimal HTTP/2 server written against the frame layer, so
// that tests can control exactly what the server announces and check exactly
// what the client sends. Flow control is accounted the way the spec allows a
// client to behave: a new SETTINGS_INITIAL_WINDOW_SIZE takes effect for the
// client when it applies the SETTINGS frame, which it acknowledges right
// after, so the server applies the change when it reads the ACK. Any DATA
// frame that exceeds the stream or connection window, or the maximum frame
// size, is recorded as a violation.
type rawH2Server struct {
	t  *testing.T
	ln net.Listener

	// Settings are sent as the server's SETTINGS frame, after SettingsDelay.
	Settings      []xhttp2.Setting
	SettingsDelay time.Duration
	// ConnWindowUpdate, if non-zero, is sent on stream 0 after SETTINGS.
	ConnWindowUpdate uint32
	// ReadMaxFrameSize, if non-zero, overrides the maximum frame size
	// accepted from the client (for tests announcing invalid values).
	ReadMaxFrameSize uint32
	// MaxFrameSize is the maximum frame size accepted from the client:
	// 16384 unless SETTINGS_MAX_FRAME_SIZE is announced in Settings.
	// HeaderTableSize likewise follows SETTINGS_HEADER_TABLE_SIZE.

	// OnRequest, if set, is called for every complete request before the
	// response is written. It may write extra frames (e.g. PUSH_PROMISE).
	OnRequest func(c *rawH2Conn, streamID uint32, n int)
	// AfterResponse, if set, is called after a response was written.
	AfterResponse func(c *rawH2Conn, streamID uint32, n int)
	// ExtraResponseHeaders are added to every response (name, value, ...).
	ExtraResponseHeaders []string
	// OnHeaders, if set, receives the decoded request header fields of
	// every request, in wire order.
	OnHeaders func(fields []hpack.HeaderField)

	mu          sync.Mutex
	violations  []string
	pings       int // PING frames received from the client (not ACKs)
	pushes      int // PUSH_PROMISE frames sent
	pushesReset int // promised streams the client reset
	requests    int
	received    []int // body sizes of completed requests
	conns       int
	open        map[net.Conn]bool
	closed      bool
	wg          sync.WaitGroup
}

func newRawH2Server(t *testing.T) *rawH2Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil) // only for its certificate
	srv.StartTLS()
	cert := srv.TLS.Certificates[0]
	srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawH2Server{
		t:  t,
		ln: tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}),
	}
	return s
}

func (s *rawH2Server) URL() string { return "https://" + s.ln.Addr().String() }

func (s *rawH2Server) start() {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := s.ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				c.Close()
				return
			}
			s.conns++
			if s.open == nil {
				s.open = make(map[net.Conn]bool)
			}
			s.open[c] = true
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() {
					s.mu.Lock()
					delete(s.open, c)
					s.mu.Unlock()
				}()
				defer c.Close()
				s.serveConn(c)
			}()
		}
	}()
	s.t.Cleanup(func() {
		s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.open {
			c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

func (s *rawH2Server) violatef(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.violations = append(s.violations, fmt.Sprintf(format, args...))
}

func (s *rawH2Server) Violations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.violations...)
}

func (s *rawH2Server) Received() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.received...)
}

func (s *rawH2Server) settingValue(id xhttp2.SettingID, def uint32) uint32 {
	for _, st := range s.Settings {
		if st.ID == id {
			return st.Val
		}
	}
	return def
}

type rawStream struct {
	window int64
	body   int
	ended  bool
}

// rawH2Conn is the server side of one connection. All frames are written
// from the connection's single goroutine.
type rawH2Conn struct {
	s    *rawH2Server
	nc   net.Conn
	fr   *xhttp2.Framer
	henc *hpack.Encoder
	hbuf bytes.Buffer

	streams      map[uint32]*rawStream
	initialWin   int64 // stream initial window in effect for the client
	pendingWin   int64 // our announced initial window, effective at ACK
	ackPending   bool
	nextPushID   uint32
	clientPushOK bool

	served       int    // responses written on this connection
	goingAway    bool   // GOAWAY sent
	goAwayLastID uint32 // streams above it are ignored after GOAWAY
}

// push promises a resource on the request stream assocID and sends the
// pushed response right away.
func (c *rawH2Conn) push(assocID uint32, path, body string) {
	id := c.nextPushID
	c.nextPushID += 2
	c.fr.WritePushPromise(xhttp2.PushPromiseParam{
		StreamID:      assocID,
		PromiseID:     id,
		BlockFragment: c.encodeHeaders(":method", "GET", ":scheme", "https", ":authority", "localhost", ":path", path),
		EndHeaders:    true,
	})
	c.fr.WriteHeaders(xhttp2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: c.encodeHeaders(":status", "200", "content-length", strconv.Itoa(len(body))),
		EndHeaders:    true,
	})
	c.fr.WriteData(id, true, []byte(body))
	c.s.mu.Lock()
	c.s.pushes++
	c.s.mu.Unlock()
}

// pushSplit is like push, but the promise's header block (which includes
// the extra header fields) is split into a PUSH_PROMISE and a CONTINUATION.
func (c *rawH2Conn) pushSplit(assocID uint32, path string, extra ...string) {
	id := c.nextPushID
	c.nextPushID += 2
	fields := append([]string{":method", "GET", ":scheme", "https", ":authority", "localhost", ":path", path}, extra...)
	block := c.encodeHeaders(fields...)
	half := len(block) / 2
	c.fr.WritePushPromise(xhttp2.PushPromiseParam{StreamID: assocID, PromiseID: id, BlockFragment: block[:half]})
	c.fr.WriteContinuation(assocID, true, block[half:])
	c.s.mu.Lock()
	c.s.pushes++
	c.s.mu.Unlock()
}

// goAway sends GOAWAY with lastID and closes the connection after linger.
func (c *rawH2Conn) goAway(lastID uint32, linger time.Duration) {
	if c.goingAway {
		return
	}
	c.goingAway = true
	c.goAwayLastID = lastID
	c.fr.WriteGoAway(lastID, xhttp2.ErrCodeNo, nil)
	nc := c.nc
	time.AfterFunc(linger, func() { nc.Close() })
}

func (c *rawH2Conn) encodeHeaders(fields ...string) []byte {
	c.hbuf.Reset()
	for i := 0; i+1 < len(fields); i += 2 {
		c.henc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	return append([]byte(nil), c.hbuf.Bytes()...)
}

func (s *rawH2Server) serveConn(nc net.Conn) {
	preface := make([]byte, len(xhttp2.ClientPreface))
	if _, err := io.ReadFull(nc, preface); err != nil {
		return // closed before speaking HTTP/2 (e.g. a surplus dial)
	}
	if string(preface) != xhttp2.ClientPreface {
		s.violatef("bad client preface: %q", preface)
		return
	}
	c := &rawH2Conn{
		s:            s,
		nc:           nc,
		fr:           xhttp2.NewFramer(nc, nc),
		streams:      make(map[uint32]*rawStream),
		initialWin:   65535,
		nextPushID:   2,
		clientPushOK: true, // SETTINGS_ENABLE_PUSH defaults to 1
	}
	c.henc = hpack.NewEncoder(&c.hbuf)
	maxFrame := s.settingValue(xhttp2.SettingMaxFrameSize, 16384)
	if s.ReadMaxFrameSize != 0 {
		maxFrame = s.ReadMaxFrameSize
	}
	c.fr.SetMaxReadFrameSize(maxFrame)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(s.settingValue(xhttp2.SettingHeaderTableSize, 4096), nil)
	c.pendingWin = int64(s.settingValue(xhttp2.SettingInitialWindowSize, 65535))

	if s.SettingsDelay > 0 {
		time.Sleep(s.SettingsDelay)
	}
	if err := c.fr.WriteSettings(s.Settings...); err != nil {
		return
	}
	c.ackPending = true
	if s.ConnWindowUpdate > 0 {
		c.fr.WriteWindowUpdate(0, s.ConnWindowUpdate)
	}
	inboundConn := int64(65535) + int64(s.ConnWindowUpdate)

	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			if errors.Is(err, xhttp2.ErrFrameTooLarge) {
				s.violatef("client sent a frame larger than %d bytes", maxFrame)
			} else if ce, ok := err.(xhttp2.ConnectionError); ok {
				s.violatef("connection error reading client frames: %v (%v)", ce, c.fr.ErrorDetail())
			}
			return
		}
		switch f := f.(type) {
		case *xhttp2.SettingsFrame:
			if f.IsAck() {
				if c.ackPending {
					delta := c.pendingWin - c.initialWin
					for _, st := range c.streams {
						st.window += delta
					}
					c.initialWin = c.pendingWin
					c.ackPending = false
				}
				continue
			}
			if v, ok := f.Value(xhttp2.SettingEnablePush); ok {
				c.clientPushOK = v == 1
			}
			c.fr.WriteSettingsAck()
		case *xhttp2.MetaHeadersFrame:
			if f.StreamID%2 == 0 {
				s.violatef("client opened even stream %d", f.StreamID)
				return
			}
			if c.goingAway && f.StreamID > c.goAwayLastID {
				continue // refused by our GOAWAY; the client retries it
			}
			if s.OnHeaders != nil {
				s.OnHeaders(append([]hpack.HeaderField(nil), f.Fields...))
			}
			st := c.streams[f.StreamID]
			if st == nil {
				st = &rawStream{window: c.initialWin}
				c.streams[f.StreamID] = st
			}
			if f.StreamEnded() {
				st.ended = true
				c.respond(f.StreamID, st)
			}
		case *xhttp2.DataFrame:
			st := c.streams[f.StreamID]
			if st == nil {
				continue // reset by us or by the client
			}
			n := int64(f.Length)
			if n > st.window {
				s.violatef("stream %d: DATA of %d bytes with %d bytes of stream window", f.StreamID, n, st.window)
			}
			if n > inboundConn {
				s.violatef("DATA of %d bytes with %d bytes of connection window", n, inboundConn)
			}
			st.window -= n
			inboundConn -= n
			st.body += len(f.Data())
			if n > 0 {
				// Consume immediately and give the window back.
				if !f.StreamEnded() {
					c.fr.WriteWindowUpdate(f.StreamID, uint32(n))
					st.window += n
				}
				c.fr.WriteWindowUpdate(0, uint32(n))
				inboundConn += n
			}
			if f.StreamEnded() {
				st.ended = true
				c.respond(f.StreamID, st)
			}
		case *xhttp2.PingFrame:
			if !f.IsAck() {
				s.mu.Lock()
				s.pings++
				s.mu.Unlock()
				c.fr.WritePing(true, f.Data)
			}
		case *xhttp2.RSTStreamFrame:
			if f.StreamID%2 == 0 {
				s.mu.Lock()
				s.pushesReset++
				s.mu.Unlock()
			}
			delete(c.streams, f.StreamID)
		case *xhttp2.WindowUpdateFrame:
			// Responses are small; outbound windows are not tracked.
		case *xhttp2.GoAwayFrame:
			return
		}
	}
}

func (c *rawH2Conn) respond(id uint32, st *rawStream) {
	s := c.s
	s.mu.Lock()
	s.requests++
	s.received = append(s.received, st.body)
	s.mu.Unlock()
	if s.OnRequest != nil {
		s.OnRequest(c, id, st.body)
	}
	body := []byte(strconv.Itoa(st.body))
	c.fr.WriteHeaders(xhttp2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: c.encodeHeaders(append([]string{":status", "200", "content-type", "text/plain", "content-length", strconv.Itoa(len(body))}, s.ExtraResponseHeaders...)...),
		EndHeaders:    true,
	})
	c.fr.WriteData(id, true, body)
	delete(c.streams, id)
	c.served++
	if s.AfterResponse != nil {
		s.AfterResponse(c, id, st.body)
	}
}
