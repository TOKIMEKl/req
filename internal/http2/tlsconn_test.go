package http2

import (
	"context"
	"crypto/tls"
	"net"
	"testing"

	"github.com/imroc/req/v3/internal/transport"
)

// R2: the TLSHandshakeContext hook result is validated, not type-asserted.
func TestDialTLSWithContextRejectsNonTLSConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	tr := &Transport{Options: &transport.Options{
		TLSHandshakeContext: func(ctx context.Context, addr string, plainConn net.Conn) (net.Conn, *tls.ConnectionState, error) {
			return plainConn, nil, nil // not a TLS connection, no state
		},
	}}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	conn, err := tr.dialTLSWithContext(context.Background(), "tcp", ln.Addr().String(), &tls.Config{})
	if err == nil {
		conn.Close()
		t.Fatal("expected an error for a TLS handshake that returned a plain connection")
	}
}
