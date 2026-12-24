// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/stretchr/testify/require"
)

// echoAccepted serves each connection accepted by ln by echoing what it reads.
func echoAccepted(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
			go func() {
				buf := make([]byte, 1024)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()

	return accepted
}

func handshakeWithin(t *testing.T, conn *Conn, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	require.NoError(t, conn.HandshakeContext(ctx))
}

// reconnectFromSameAddress establishes a session, drops the client socket
// without close_notify, and reconnects from the same local port. The new
// ClientHello must be served by a new server conn (RFC 6347 §4.2.8).
func reconnectFromSameAddress(t *testing.T, serverOpts []ServerOption, clientOpts []ClientOption) {
	t.Helper()
	cert, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	ln, err := ListenAddr("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		append([]ServerOption{WithCertificates(cert)}, serverOpts...)...)
	require.NoError(t, err)
	defer func() { require.NoError(t, ln.Close()) }()
	accepted := echoAccepted(t, ln)
	raddr, ok := ln.Addr().(*net.UDPAddr)
	require.True(t, ok)

	pc1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	port := pc1.LocalAddr().(*net.UDPAddr).Port //nolint:forcetypeassert
	c1, err := Client(pc1, raddr, append([]ClientOption{WithInsecureSkipVerify(true)}, clientOpts...)...)
	require.NoError(t, err)
	handshakeWithin(t, c1, 5*time.Second)
	_, err = c1.Write([]byte("one"))
	require.NoError(t, err)
	<-accepted
	// The client vanishes: its socket goes away without close_notify.
	require.NoError(t, pc1.Close())

	pc2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	require.NoError(t, err)
	c2, err := Client(pc2, raddr, append([]ClientOption{WithInsecureSkipVerify(true)}, clientOpts...)...)
	require.NoError(t, err)
	defer func() { _ = c2.Close() }()
	handshakeWithin(t, c2, 5*time.Second)

	_, err = c2.Write([]byte("two"))
	require.NoError(t, err)
	<-accepted
	buf := make([]byte, 16)
	n, err := io.ReadAtLeast(c2, buf, 3)
	require.NoError(t, err)
	require.Equal(t, "two", string(buf[:n]))
}

// TestListenerReconnectFromSameAddress covers a client restarting from the
// same address after its session was established.
func TestListenerReconnectFromSameAddress(t *testing.T) {
	reconnectFromSameAddress(t, nil, nil)
}

// TestListenerReconnectFromSameAddressWithCID runs the same scenario with
// connection IDs negotiated, so the established session is also CID-routed.
func TestListenerReconnectFromSameAddressWithCID(t *testing.T) {
	cid := RandomCIDGenerator(8)
	reconnectFromSameAddress(t,
		[]ServerOption{WithConnectionID(cid, CIDPathMigrationReject)},
		[]ClientOption{WithConnectionID(cid, CIDPathMigrationReject)},
	)
}
