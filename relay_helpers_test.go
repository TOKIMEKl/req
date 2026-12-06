package req

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Shared fixtures for the relay-core hardening tests: a fake forward proxy
// that records every upstream connection it opens, and a test server that
// records every TCP connection it accepts. Together they let a test prove
// that no connection reached the server without going through the proxy.

// recordingListener records the remote address of every accepted connection.
type recordingListener struct {
	net.Listener
	mu      sync.Mutex
	remotes []string
}

func (l *recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.remotes = append(l.remotes, c.RemoteAddr().String())
		l.mu.Unlock()
	}
	return c, err
}

func (l *recordingListener) accepted() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.remotes...)
}

// trackedServer is an httptest.Server whose accepted TCP connections are
// recorded (below the TLS layer).
type trackedServer struct {
	*httptest.Server
	ln *recordingListener
}

func newTrackedServer(t *testing.T, handler http.Handler, useTLS, h2 bool) *trackedServer {
	t.Helper()
	ts := httptest.NewUnstartedServer(handler)
	rl := &recordingListener{Listener: ts.Listener}
	ts.Listener = rl
	if useTLS {
		ts.EnableHTTP2 = h2
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	return &trackedServer{Server: ts, ln: rl}
}

// directConns returns the accepted connections that did not come from p.
func (s *trackedServer) directConns(p *countingProxy) []string {
	var direct []string
	for _, ra := range s.ln.accepted() {
		if !p.ownsUpstream(ra) {
			direct = append(direct, ra)
		}
	}
	return direct
}

type proxyKind string

const (
	proxyHTTP   proxyKind = "http"   // plain HTTP proxy, CONNECT for https targets
	proxyHTTPS  proxyKind = "https"  // TLS to the proxy, then CONNECT
	proxySOCKS5 proxyKind = "socks5" // SOCKS5, no auth
	proxySOCKS4 proxyKind = "socks4" // SOCKS4 (IPv4 destinations)
)

// countingProxy is a minimal forward proxy for tests.
type countingProxy struct {
	kind proxyKind
	ln   net.Listener

	// hang makes the proxy accept connections and read whatever the client
	// sends without ever answering the handshake.
	hang atomic.Bool

	// hosts maps host names to addresses for upstream dials (the proxy's
	// own DNS), set before use.
	hosts map[string]string

	mu        sync.Mutex
	accepted  int
	tunnels   int
	targets   []string
	upstreams map[string]bool // local addresses of upstream connections
	conns     map[net.Conn]bool
	frozen    []*atomic.Bool // one per live tunnel, see freezeTunnels

	wg sync.WaitGroup
}

func newCountingProxy(t *testing.T, kind proxyKind) *countingProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if kind == proxyHTTPS {
		srv := httptest.NewUnstartedServer(nil) // only used for its test certificate
		srv.StartTLS()
		cert := srv.TLS.Certificates[0]
		srv.Close()
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	p := &countingProxy{
		kind:      kind,
		ln:        ln,
		upstreams: make(map[string]bool),
		conns:     make(map[net.Conn]bool),
	}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(p.close)
	return p
}

func (p *countingProxy) URL() *url.URL {
	return &url.URL{Scheme: string(p.kind), Host: p.ln.Addr().String()}
}

func (p *countingProxy) stats() (accepted, tunnels int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accepted, p.tunnels
}

// liveConns returns the number of open connections on the proxy, client side
// and upstream side.
func (p *countingProxy) liveConns() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

func (p *countingProxy) ownsUpstream(addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upstreams[addr]
}

// freezeTunnels makes every currently established tunnel silently drop all
// traffic in both directions (like a dead path), while new tunnels keep
// working.
func (p *countingProxy) freezeTunnels() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.frozen {
		f.Store(true)
	}
}

func (p *countingProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		return false
	}
	p.conns[c] = true
	return true
}

func (p *countingProxy) untrack(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.conns, c)
}

func (p *countingProxy) close() {
	p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		c.Close()
	}
	p.conns = nil
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *countingProxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c) {
			c.Close()
			return
		}
		p.mu.Lock()
		p.accepted++
		p.mu.Unlock()
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.untrack(c)
			defer c.Close()
			p.handle(c)
		}()
	}
}

func (p *countingProxy) handle(c net.Conn) {
	if p.hang.Load() {
		io.Copy(io.Discard, c)
		return
	}
	br := bufio.NewReader(c)
	var (
		target string
		reply  func(ok bool) error
		err    error
	)
	switch p.kind {
	case proxyHTTP, proxyHTTPS:
		target, reply, err = readHTTPConnect(br, c)
	case proxySOCKS5:
		target, reply, err = readSOCKS5Connect(br, c)
	case proxySOCKS4:
		target, reply, err = readSOCKS4Connect(br, c)
	default:
		err = fmt.Errorf("unknown proxy kind %q", p.kind)
	}
	if err != nil {
		return
	}
	dialAddr := target
	if host, port, err := net.SplitHostPort(target); err == nil && p.hosts[host] != "" {
		dialAddr = net.JoinHostPort(p.hosts[host], port)
	}
	up, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		reply(false)
		return
	}
	if !p.track(up) {
		up.Close()
		return
	}
	defer p.untrack(up)
	defer up.Close()
	frozen := new(atomic.Bool)
	p.mu.Lock()
	p.tunnels++
	p.targets = append(p.targets, target)
	p.upstreams[up.LocalAddr().String()] = true
	p.frozen = append(p.frozen, frozen)
	p.mu.Unlock()
	if reply(true) != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { relay(up, br, frozen); up.Close(); done <- struct{}{} }()
	go func() { relay(c, up, frozen); c.Close(); done <- struct{}{} }()
	<-done
	<-done
}

// relay copies src to dst until an error, dropping data while frozen is set.
func relay(dst io.Writer, src io.Reader, frozen *atomic.Bool) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !frozen.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func readHTTPConnect(br *bufio.Reader, w io.Writer) (string, func(bool) error, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return "", nil, err
	}
	if req.Method != http.MethodConnect {
		io.WriteString(w, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return "", nil, errors.New("not a CONNECT request")
	}
	reply := func(ok bool) error {
		if ok {
			_, err := io.WriteString(w, "HTTP/1.1 200 Connection established\r\n\r\n")
			return err
		}
		_, err := io.WriteString(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return err
	}
	return req.Host, reply, nil
}

func readSOCKS5Connect(br *bufio.Reader, w io.Writer) (string, func(bool) error, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", nil, err
	}
	if hdr[0] != 5 {
		return "", nil, errors.New("not socks5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", nil, err
	}
	if _, err := w.Write([]byte{5, 0}); err != nil { // no authentication
		return "", nil, err
	}
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return "", nil, err
	}
	if req[0] != 5 || req[1] != 1 {
		w.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}) // command not supported
		return "", nil, errors.New("not a socks5 CONNECT")
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return "", nil, err
		}
		host = net.IP(ip).String()
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return "", nil, err
		}
		host = net.IP(ip).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		name := make([]byte, l)
		if _, err := io.ReadFull(br, name); err != nil {
			return "", nil, err
		}
		host = string(name)
	default:
		return "", nil, errors.New("bad socks5 address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(br, port[:]); err != nil {
		return "", nil, err
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:]))))
	reply := func(ok bool) error {
		code := byte(0)
		if !ok {
			code = 5 // connection refused
		}
		_, err := w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return err
	}
	return target, reply, nil
}

func readSOCKS4Connect(br *bufio.Reader, w io.Writer) (string, func(bool) error, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return "", nil, err
	}
	if hdr[0] != 4 || hdr[1] != 1 {
		return "", nil, errors.New("not a socks4 CONNECT")
	}
	if _, err := br.ReadString(0); err != nil { // user id
		return "", nil, err
	}
	host := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7]).String()
	if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 { // socks4a
		name, err := br.ReadString(0)
		if err != nil {
			return "", nil, err
		}
		host = name[:len(name)-1]
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(hdr[2:4]))))
	reply := func(ok bool) error {
		code := byte(90)
		if !ok {
			code = 91
		}
		_, err := w.Write([]byte{0, code, 0, 0, 0, 0, 0, 0})
		return err
	}
	return target, reply, nil
}

// waitFor polls cond until it returns true or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
