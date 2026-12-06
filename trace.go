package req

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http/httptrace"
	"sync"
	"time"
)

const (
	traceFmt = `TotalTime         : %v
DNSLookupTime     : %v
TCPConnectTime    : %v
TLSHandshakeTime  : %v
FirstResponseTime : %v
ResponseTime      : %v
IsConnReused:     : false
RemoteAddr        : %v
LocalAddr         : %v`
	traceReusedFmt = `TotalTime         : %v
FirstResponseTime : %v
ResponseTime      : %v
IsConnReused:     : true
RemoteAddr        : %v
LocalAddr         : %v`
)

// Blame return the human-readable reason of why request is slowing.
func (t TraceInfo) Blame() string {
	if t.RemoteAddr == nil {
		return "trace is not enabled"
	}
	var mk string
	var mv time.Duration
	m := map[string]time.Duration{
		"on dns lookup":    t.DNSLookupTime,
		"on tcp connect":   t.TCPConnectTime,
		"on tls handshake": t.TLSHandshakeTime,
		"from connection ready to server respond first byte":   t.FirstResponseTime,
		"from server respond first byte to request completion": t.ResponseTime,
	}
	for k, v := range m {
		if v > mv {
			mk = k
			mv = v
		}
	}
	if mk == "" {
		return "nothing to blame"
	}
	return fmt.Sprintf("the request total time is %v, and costs %v %s", t.TotalTime, mv, mk)
}

// String return the details of trace information.
func (t TraceInfo) String() string {
	if t.RemoteAddr == nil {
		return "trace is not enabled"
	}
	if t.IsConnReused {
		return fmt.Sprintf(traceReusedFmt, t.TotalTime, t.FirstResponseTime, t.ResponseTime, t.RemoteAddr, t.LocalAddr)
	}
	return fmt.Sprintf(traceFmt, t.TotalTime, t.DNSLookupTime, t.TCPConnectTime, t.TLSHandshakeTime, t.FirstResponseTime, t.ResponseTime, t.RemoteAddr, t.LocalAddr)
}

// TraceInfo represents the trace information.
type TraceInfo struct {
	// DNSLookupTime is a duration that transport took to perform
	// DNS lookup.
	DNSLookupTime time.Duration

	// ConnectTime is a duration that took to obtain a successful connection.
	ConnectTime time.Duration

	// TCPConnectTime is a duration that took to obtain the TCP connection.
	TCPConnectTime time.Duration

	// TLSHandshakeTime is a duration that TLS handshake took place.
	TLSHandshakeTime time.Duration

	// FirstResponseTime is a duration that server took to respond first byte since
	// connection ready (after tls handshake if it's tls and not a reused connection).
	FirstResponseTime time.Duration

	// ResponseTime is a duration since first response byte from server to
	// request completion.
	ResponseTime time.Duration

	// TotalTime is a duration that total request took end-to-end.
	TotalTime time.Duration

	// IsConnReused is whether this connection has been previously
	// used for another HTTP request.
	IsConnReused bool

	// IsConnWasIdle is whether this connection was obtained from an
	// idle pool.
	IsConnWasIdle bool

	// ConnIdleTime is a duration how long the connection was previously
	// idle, if IsConnWasIdle is true.
	ConnIdleTime time.Duration

	// RemoteAddr returns the remote network address.
	RemoteAddr net.Addr

	// LocalAddr returns the local network address.
	LocalAddr net.Addr
}

// traceTimes holds the timestamps collected by a clientTrace.
type traceTimes struct {
	getConn              time.Time
	dnsStart             time.Time
	dnsDone              time.Time
	connectDone          time.Time
	tlsHandshakeStart    time.Time
	tlsHandshakeDone     time.Time
	gotConn              time.Time
	gotFirstResponseByte time.Time
	endTime              time.Time
	gotConnInfo          httptrace.GotConnInfo
}

// clientTrace collects the httptrace events of a request.
//
// The httptrace hooks may be called concurrently from different goroutines
// and some of them may be called after the request has completed or failed
// (for example by a dial that is still being torn down), so all access to
// the collected times goes through mu.
type clientTrace struct {
	mu sync.Mutex
	traceTimes
}

// snapshot returns a consistent copy of the collected times.
func (t *clientTrace) snapshot() traceTimes {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.traceTimes
}

func (t *clientTrace) setEndTime(end time.Time) {
	t.mu.Lock()
	t.endTime = end
	t.mu.Unlock()
}

func (t *clientTrace) update(fn func(tt *traceTimes)) {
	t.mu.Lock()
	fn(&t.traceTimes)
	t.mu.Unlock()
}

func (t *clientTrace) createContext(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(
		ctx,
		&httptrace.ClientTrace{
			DNSStart: func(_ httptrace.DNSStartInfo) {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.dnsStart = now })
			},
			DNSDone: func(_ httptrace.DNSDoneInfo) {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.dnsDone = now })
			},
			ConnectStart: func(_, _ string) {
				now := time.Now()
				t.update(func(tt *traceTimes) {
					if tt.dnsDone.IsZero() {
						tt.dnsDone = now
					}
					if tt.dnsStart.IsZero() {
						tt.dnsStart = tt.dnsDone
					}
				})
			},
			ConnectDone: func(net, addr string, err error) {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.connectDone = now })
			},
			GetConn: func(_ string) {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.getConn = now })
			},
			GotConn: func(ci httptrace.GotConnInfo) {
				now := time.Now()
				t.update(func(tt *traceTimes) {
					tt.gotConn = now
					tt.gotConnInfo = ci
				})
			},
			GotFirstResponseByte: func() {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.gotFirstResponseByte = now })
			},
			TLSHandshakeStart: func() {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.tlsHandshakeStart = now })
			},
			TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
				now := time.Now()
				t.update(func(tt *traceTimes) { tt.tlsHandshakeDone = now })
			},
		},
	)
}
