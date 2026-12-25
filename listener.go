// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"net"

	"github.com/pion/dtls/v4/internal/net/udp"
	dtlsnet "github.com/pion/dtls/v4/pkg/net"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/pion/dtls/v4/pkg/protocol/recordlayer"
)

func packetListenerOptions(config *dtlsConfig) []udp.ListenerOption {
	opts := []udp.ListenerOption{
		udp.WithAcceptFilter(func(packet []byte) bool {
			pkts, _ := recordlayer.UnpackDatagram(packet, recordlayer.UnpackDatagramConfig{})
			if len(pkts) == 0 {
				return false
			}
			h, err := recordlayer.ParseRecord(pkts[0], 0)
			if err != nil {
				return false
			}

			return h.ContentType() == protocol.ContentTypeHandshake
		}),
		udp.WithReceiveBufferSize(config.ReceiveBufferSize),
		udp.WithDatagramClassifier(func(packet []byte) (bool, bool) {
			return classifyDatagram(packet, config.ReceiveCIDLength)
		}),
	}
	// A non-empty local receive CID must also be supported by listener routing.
	if config.ReceiveCIDLength > 0 {
		opts = append(opts, udp.WithDatagramRouter(cidDatagramRouter(config.ReceiveCIDLength)))
	}

	return opts
}

// classifyDatagram reports whether the first record of packet is an epoch-0
// ClientHello (clientHello), and whether any record in packet is protected at
// epoch 1 or later (protected). DTLS 1.3 unified records carry their epoch in
// the low bits of the header, and a non-zero value means protected.
func classifyDatagram(packet []byte, cidLength int) (clientHello, protected bool) {
	pkts, _ := recordlayer.UnpackDatagram(packet, recordlayer.UnpackDatagramConfig{CIDLength: cidLength})
	for i, raw := range pkts {
		hdr, err := recordlayer.ParseRecord(raw, cidLength)
		if err != nil {
			continue
		}
		if hdr.IsUnified() {
			protected = protected || hdr.EpochLow() != 0

			continue
		}
		if hdr.Epoch() >= 1 {
			protected = true

			continue
		}
		if i == 0 && hdr.ContentType() == protocol.ContentTypeHandshake {
			payload := hdr.Payload()
			clientHello = len(payload) > 0 && payload[0] == byte(handshake.TypeClientHello)
		}
	}

	return clientHello, protected
}

func newListenerWithConfig(parent dtlsnet.PacketListener, config *dtlsConfig) net.Listener {
	return &listener{
		config: config,
		parent: parent,
	}
}

func buildListenerConfig(opts ...ServerOption) (*dtlsConfig, error) {
	config, err := buildServerConfig(opts...)
	if err != nil {
		return nil, err
	}
	if err = validateConfig(config); err != nil {
		return nil, err
	}

	return config, nil
}

func listenWithConfig(conn net.PacketConn, config *dtlsConfig) net.Listener {
	return newListenerWithConfig(udp.Listen(conn, packetListenerOptions(config)...), config)
}

// Listen creates a DTLS listener over an existing packet connection.
func Listen(conn net.PacketConn, opts ...ServerOption) (net.Listener, error) {
	config, err := buildListenerConfig(opts...)
	if err != nil {
		return nil, err
	}

	return listenWithConfig(conn, config), nil
}

// ListenAddr creates a DTLS listener bound to laddr.
func ListenAddr(network string, laddr *net.UDPAddr, opts ...ServerOption) (net.Listener, error) {
	config, err := buildListenerConfig(opts...)
	if err != nil {
		return nil, err
	}

	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, err
	}

	return listenWithConfig(conn, config), nil
}

// NewListener creates a DTLS listener which accepts connections from an inner packet listener.
func NewListener(inner dtlsnet.PacketListener, opts ...ServerOption) (net.Listener, error) {
	config, err := buildListenerConfig(opts...)
	if err != nil {
		return nil, err
	}

	return newListenerWithConfig(inner, config), nil
}

// listener represents a DTLS listener.
type listener struct {
	config *dtlsConfig
	parent dtlsnet.PacketListener
}

// Accept waits for and returns the next connection to the listener.
// Connections rejected by OnConnectionAttempt are closed and skipped.
// Errors from the underlying listener are returned.
// The handshake is performed on the first Read or Write.
func (l *listener) Accept() (net.Conn, error) {
	for {
		packetConn, raddr, err := l.parent.Accept()
		if err != nil {
			return nil, err
		}

		if l.config.OnConnectionAttempt != nil {
			if err = l.config.OnConnectionAttempt(raddr); err != nil {
				_ = packetConn.Close()

				continue
			}
		}

		conn, err := createConn(packetConn, raddr, l.config, false, nil)
		if err != nil {
			_ = packetConn.Close()

			return nil, err
		}

		return conn, nil
	}
}

// Close closes the listener.
// Any blocked Accept operations will be unblocked and return errors.
// Already Accepted connections are not closed.
func (l *listener) Close() error {
	return l.parent.Close()
}

// Addr returns the listener's network address.
func (l *listener) Addr() net.Addr {
	return l.parent.Addr()
}
