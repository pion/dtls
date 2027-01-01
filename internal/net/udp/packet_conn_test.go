// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !js

// Package udp implements DTLS specific UDP networking primitives.
package udp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	dtlsnet "github.com/pion/dtls/v4/pkg/net"
	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
)

var (
	errHandshakeFailed = errors.New("handshake failed")
	errUDPCastFailed   = fmt.Errorf("failed to cast listener Addr to *net.UDPAddr")
)

func TestStressDuplex(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	// Run the test
	stressDuplex(t)
}

type rw struct {
	p     net.PacketConn
	raddr net.Addr
}

func fromPC(p net.PacketConn, raddr net.Addr) *rw {
	return &rw{
		p:     p,
		raddr: raddr,
	}
}

func (r *rw) Read(p []byte) (int, error) {
	n, _, err := r.p.ReadFrom(p)

	return n, err
}

func (r *rw) Write(p []byte) (int, error) {
	return r.p.WriteTo(p, r.raddr)
}

func stressDuplex(t *testing.T) {
	t.Helper()

	listener, ca, cb, err := pipe()
	assert.NoError(t, err)

	defer func() {
		assert.NoError(t, ca.Close())
		assert.NoError(t, cb.Close())
		assert.NoError(t, listener.Close())
	}()

	opt := test.Options{
		MsgSize:  2048,
		MsgCount: 1, // Can't rely on UDP message order in CI
	}

	assert.NoError(t, test.StressDuplex(fromPC(ca, cb.LocalAddr()), cb, opt))
}

func TestListenerCloseTimeout(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 5)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	listener, ca, _, err := pipe()
	assert.NoError(t, err)

	assert.NoError(t, listener.Close())

	// Close client after server closes to cleanup
	assert.NoError(t, ca.Close())
}

func TestListenerCloseUnaccepted(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	const backlog = 2

	network, addr := getConfig()
	listener, err := listenAddr(network, addr, WithBacklog(backlog))
	assert.NoError(t, err)

	for i := range backlog {
		aAddr, ok := listener.Addr().(*net.UDPAddr)
		assert.True(t, ok)
		conn, dErr := net.DialUDP(network, nil, aAddr)
		if dErr != nil {
			assert.Fail(t, "dial failed: %v", dErr)

			continue
		}
		_, wErr := conn.Write([]byte{byte(i)})
		assert.NoError(t, wErr)
		assert.NoError(t, conn.Close())
	}

	time.Sleep(100 * time.Millisecond) // Wait all packets being processed by readLoop

	// Unaccepted connections must be closed by listener.Close()
	assert.NoError(t, listener.Close())
}

func TestListenerAcceptFilter(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	testCases := map[string]struct {
		packet []byte
		accept bool
	}{
		"CreateConn": {
			packet: []byte{0xAA},
			accept: true,
		},
		"Discarded": {
			packet: []byte{0x00},
			accept: false,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			network, addr := getConfig()
			listener, err := listenAddr(network, addr, WithAcceptFilter(func(pkt []byte) bool {
				return pkt[0] == 0xAA
			}))
			assert.NoError(t, err)

			var wgAcceptLoop sync.WaitGroup
			wgAcceptLoop.Add(1)
			defer func() {
				assert.NoError(t, listener.Close())
				wgAcceptLoop.Wait()
			}()
			aAddr, ok := listener.Addr().(*net.UDPAddr)
			assert.True(t, ok)
			conn, err := net.DialUDP(network, nil, aAddr)
			assert.NoError(t, err)

			_, err = conn.Write(testCase.packet)
			assert.NoError(t, err)

			defer func() {
				assert.NoError(t, conn.Close())
			}()

			chAccepted := make(chan struct{})
			go func() {
				defer wgAcceptLoop.Done()

				conn, _, aArr := listener.Accept()
				if aArr != nil {
					assert.ErrorIs(t, aArr, ErrClosedListener)

					return
				}
				close(chAccepted)
				assert.NoError(t, conn.Close())
			}()

			var accepted bool
			select {
			case <-chAccepted:
				accepted = true
			case <-time.After(10 * time.Millisecond):
			}

			assert.Equal(t, testCase.accept, accepted)
		})
	}
}

func TestListenerConcurrent(t *testing.T) {
	// Limit runtime in case of deadlocks
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines
	report := test.CheckRoutines(t)
	defer report()

	const backlog = 2

	network, addr := getConfig()
	listener, err := listenAddr(network, addr, WithBacklog(backlog))
	assert.NoError(t, err)

	for i := range backlog + 1 {
		addr, ok := listener.Addr().(*net.UDPAddr)
		assert.True(t, ok)
		conn, dErr := net.DialUDP(network, nil, addr)
		if dErr != nil {
			assert.Fail(t, "Failed to dial UDP: %v", dErr)

			continue
		}
		_, wErr := conn.Write([]byte{byte(i)})
		assert.NoError(t, wErr)
		assert.NoError(t, conn.Close())
	}

	time.Sleep(100 * time.Millisecond) // Wait all packets being processed by readLoop

	for i := range backlog {
		conn, _, lErr := listener.Accept()
		if lErr != nil {
			assert.Fail(t, "Failed to accept connection: %v", lErr)

			continue
		}
		b := make([]byte, 1)
		n, _, lErr := conn.ReadFrom(b)
		assert.NoError(t, lErr)
		assert.Equal(t, b[:n], []byte{byte(i)})
		assert.NoError(t, conn.Close())
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, _, lErr := listener.Accept()
		assert.ErrorIs(t, lErr, ErrClosedListener)
		if lErr == nil {
			assert.NoError(t, conn.Close())
		}
	}()

	time.Sleep(100 * time.Millisecond) // Last Accept should be discarded
	assert.NoError(t, listener.Close())

	wg.Wait()
}

func pipe() (dtlsnet.PacketListener, net.PacketConn, *net.UDPConn, error) {
	// Start listening
	network, addr := getConfig()
	listener, err := listenAddr(network, addr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to listen: %w", err)
	}

	// Open a connection
	var dConn *net.UDPConn
	dAddr, ok := listener.Addr().(*net.UDPAddr)
	if !ok {
		return nil, nil, nil, errUDPCastFailed
	}
	dConn, err = net.DialUDP(network, nil, dAddr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to dial: %w", err)
	}

	// Write to the connection to initiate it
	handshake := "hello"
	_, err = dConn.Write([]byte(handshake))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to write to dialed Conn: %w", err)
	}

	// Accept the connection
	var lConn net.PacketConn
	lConn, _, err = listener.Accept()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to accept Conn: %w", err)
	}

	var n int
	buf := make([]byte, len(handshake))
	if n, _, err = lConn.ReadFrom(buf); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read handshake: %w", err)
	}

	result := string(buf[:n])
	if handshake != result {
		return nil, nil, nil, fmt.Errorf("%w: %s != %s", errHandshakeFailed, handshake, result)
	}

	return listener, lConn, dConn, nil
}

func getConfig() (string, *net.UDPAddr) {
	return "udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}
}

func listenAddr(network string, addr *net.UDPAddr, opts ...ListenerOption) (dtlsnet.PacketListener, error) {
	conn, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}

	return Listen(conn, opts...), nil
}

func TestConnClose(t *testing.T) {
	lim := test.TimeOut(time.Second * 5)
	defer lim.Stop()

	t.Run("Close", func(t *testing.T) {
		// Check for leaking routines
		report := test.CheckRoutines(t)
		defer report()

		udpListener, ca, cb, errPipe := pipe()
		assert.NoError(t, errPipe)
		assert.NoError(t, ca.Close())
		assert.NoError(t, cb.Close())
		assert.NoError(t, udpListener.Close())
	})
	t.Run("CloseError1", func(t *testing.T) {
		// Check for leaking routines
		report := test.CheckRoutines(t)
		defer report()

		udpListener, ca, cb, errPipe := pipe()
		assert.NoError(t, errPipe)

		// Close l.pConn to inject error.
		listener, ok := udpListener.(*listener)
		assert.True(t, ok)
		assert.NoError(t, listener.pConn.Close())
		assert.NoError(t, cb.Close())
		assert.NoError(t, ca.Close())
		assert.Error(t, udpListener.Close())
	})
	t.Run("CloseError2", func(t *testing.T) {
		// Check for leaking routines
		report := test.CheckRoutines(t)
		defer report()

		l, ca, cb, errPipe := pipe()
		assert.NoError(t, errPipe)

		// Close l.pConn to inject error.
		listener, ok := l.(*listener)
		assert.True(t, ok)
		assert.NoError(t, listener.pConn.Close())
		assert.NoError(t, cb.Close())
		assert.NoError(t, l.Close())
		assert.Error(t, ca.Close())
	})
	t.Run("CancelRead", func(t *testing.T) {
		// Limit runtime in case of deadlocks
		lim := test.TimeOut(time.Second * 5)
		defer lim.Stop()

		// Check for leaking routines
		report := test.CheckRoutines(t)
		defer report()

		listener, ca, cb, errPipe := pipe()
		assert.NoError(t, errPipe)

		errC := make(chan error, 1)
		go func() {
			buf := make([]byte, 1024)
			// This read will block because we don't write on the other side.
			// Calling Close must unblock the call.
			_, _, err := ca.ReadFrom(buf)
			errC <- err
		}()

		assert.NoError(t, ca.Close()) // Trigger Read cancellation.

		// Main test condition, Read should return
		// after ca.Close() by closing the buffer.
		assert.ErrorIs(t, <-errC, io.EOF)
		assert.NoError(t, cb.Close())
		assert.NoError(t, listener.Close())
	})
}

func TestListenerCustomConnIDs(t *testing.T) { //nolint:cyclop
	const helloPayload, setPayload = "hello", "set"
	const serverCount, clientCount = 5, 20
	// Limit runtime in case of deadlocks.
	lim := test.TimeOut(time.Second * 20)
	defer lim.Stop()

	// Check for leaking routines.
	report := test.CheckRoutines(t)
	defer report()

	type pkt struct {
		ID      int
		Payload string
	}
	network, addr := getConfig()
	listener, err := listenAddr(network, addr,
		// For all datagrams other than the initial "hello" packet, use the ID
		// to route.
		WithDatagramRouter(func(buf []byte) (string, bool) {
			var p pkt
			if err := json.Unmarshal(buf, &p); err != nil {
				return "", false
			}
			if p.Payload == helloPayload {
				return "", false
			}

			return fmt.Sprint(p.ID), true
		}),
	)
	assert.NoError(t, err)

	var clientWg sync.WaitGroup
	var phaseOne [5]chan struct{}
	for i := range phaseOne {
		phaseOne[i] = make(chan struct{}) //nolint:gosec // not out of range access.
	}
	var serverWg sync.WaitGroup
	clientMap := map[string]struct{}{}
	var clientMapMu sync.Mutex
	// Start servers.
	for range serverCount {
		serverWg.Add(1)
		go func() {
			defer serverWg.Done()
			// The first payload from the accepted connection should inform
			// which connection this server is.
			conn, _, err := listener.Accept()
			assert.NoError(t, err)

			buf := make([]byte, 100)
			n, raddr, rErr := conn.ReadFrom(buf)
			assert.NoError(t, rErr)

			var udpPkt pkt
			assert.NoError(t, json.Unmarshal(buf[:n], &udpPkt))

			// First message should be a hello and custom connection
			// ID function will use remote address as identifier.
			assert.Equal(t, helloPayload, udpPkt.Payload)
			connID := udpPkt.ID

			// Register the connection ID before advertising it to the peer.
			packetConn, ok := conn.(*PacketConn)
			assert.True(t, ok)
			assert.NoError(t, packetConn.RegisterCID(fmt.Append(nil, connID)))

			// Send set message to advertise the registered ID.
			buf, err = json.Marshal(&pkt{
				ID:      connID,
				Payload: setPayload,
			})
			assert.NoError(t, err)

			_, wErr := conn.WriteTo(buf, raddr)
			assert.NoError(t, wErr)

			// Signal to the corresponding clients that connection ID has been
			// set.
			close(phaseOne[connID])
			// Receive packets, ensuring that each one came from a different
			// client remote address and has a unique payload.
			for range clientCount / serverCount {
				buf := make([]byte, 100)
				n, _, err := conn.ReadFrom(buf)
				assert.NoError(t, err)

				var udpPkt pkt
				assert.NoError(t, json.Unmarshal(buf[:n], &udpPkt))
				assert.Equal(t, connID, udpPkt.ID)

				// Ensure we only ever receive one message from a given client.
				clientMapMu.Lock()
				_, exists := clientMap[udpPkt.Payload]
				assert.Falsef(t, exists, "Multiple messages from single client %s", udpPkt.Payload)
				clientMap[udpPkt.Payload] = struct{}{}
				clientMapMu.Unlock()
			}
			assert.NoError(t, conn.Close())
		}()
	}

	// Start a client per server to send initial "hello" message and receive a
	// "set" message.
	for i := range serverCount {
		clientWg.Add(1)
		go func(connID int) {
			defer clientWg.Done()
			addr, ok := listener.Addr().(*net.UDPAddr)
			assert.True(t, ok)
			conn, dErr := net.DialUDP(network, nil, addr)
			assert.NoError(t, dErr)

			hbuf, err := json.Marshal(&pkt{
				ID:      connID,
				Payload: helloPayload,
			})
			assert.NoError(t, err)

			_, wErr := conn.Write(hbuf)
			assert.NoError(t, wErr)

			var udpPacket pkt
			buf := make([]byte, 100)
			n, err := conn.Read(buf)
			assert.NoError(t, err)

			assert.NoError(t, json.Unmarshal(buf[:n], &udpPacket))

			// The set message advertises the registered connection ID.
			assert.Equal(t, setPayload, udpPacket.Payload)

			// Ensure the connection ID matches what the "hello" message
			// indicated.
			assert.Equal(t, connID, udpPacket.ID)

			// Close connection. We will reconnect from a different remote
			// address using the same connection ID.
			assert.NoError(t, conn.Close())
		}(i)
	}

	// Spawn clients sending to server connections.
	for i := 1; i <= clientCount; i++ {
		clientWg.Add(1)
		go func(connID int, clientID string) {
			defer clientWg.Done()
			// Ensure that we are using a connection ID for packet
			// routing prior to sending any messages.
			<-phaseOne[connID]
			addr, ok := listener.Addr().(*net.UDPAddr)
			assert.True(t, ok)
			conn, dErr := net.DialUDP(network, nil, addr)
			assert.NoError(t, dErr)

			// Send a packet with a connection ID and this client's unique ID.
			buf, err := json.Marshal(&pkt{
				ID:      connID,
				Payload: clientID,
			})
			assert.NoError(t, err)

			_, wErr := conn.Write(buf)
			assert.NoError(t, wErr)
			assert.NoError(t, conn.Close())
		}(i%serverCount, fmt.Sprintf("client-%d", i))
	}

	// Wait for clients to exit.
	clientWg.Wait()
	// Wait for servers to exit.
	serverWg.Wait()
	assert.NoError(t, listener.Close())
}

type shortBufferPacketConn struct {
	net.PacketConn
	err         error
	keepPrefix  bool
	missingAddr bool
}

func (c *shortBufferPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	if c.err == nil {
		return c.PacketConn.ReadFrom(buf)
	}

	packet := make([]byte, 1024)
	n, addr, err := c.PacketConn.ReadFrom(packet)
	if err != nil {
		return n, addr, err
	}
	err, c.err = c.err, nil
	if !c.keepPrefix {
		return 0, nil, err
	}
	if c.missingAddr {
		addr = nil
	}

	return copy(buf, packet[:n]), addr, err
}

func TestListenerIngressPreservesTruncatedPrefix(t *testing.T) {
	const receiveLimit = 4

	for _, testCase := range []struct {
		name        string
		err         error
		keepPrefix  bool
		missingAddr bool
		terminal    bool
	}{
		// windows reports truncation without the sender address needed to route the prefix.
		{name: "UDP truncation", keepPrefix: runtime.GOOS != "windows"},
		{name: "short buffer without prefix", err: io.ErrShortBuffer},
		{name: "wrapped short buffer without prefix", err: fmt.Errorf("read: %w", io.ErrShortBuffer)},
		{name: "short buffer with prefix", err: io.ErrShortBuffer, keepPrefix: true},
		{name: "wrapped short buffer with prefix", err: fmt.Errorf("read: %w", io.ErrShortBuffer), keepPrefix: true},
		{name: "short buffer with prefix but no address", err: io.ErrShortBuffer, keepPrefix: true, missingAddr: true},
		{name: "other read error", err: io.ErrUnexpectedEOF, keepPrefix: true, terminal: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			listenConfig := net.ListenConfig{}
			receiver, err := listenConfig.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
			assert.NoError(t, err)
			sender, err := listenConfig.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
			if !assert.NoError(t, err) {
				assert.NoError(t, receiver.Close())

				return
			}
			t.Cleanup(func() { assert.NoError(t, sender.Close()) })
			filtered := make(chan []byte, 1)
			listener := Listen(
				&shortBufferPacketConn{
					PacketConn: receiver, err: testCase.err,
					keepPrefix: testCase.keepPrefix, missingAddr: testCase.missingAddr,
				},
				WithReceiveBufferSize(receiveLimit),
				WithAcceptFilter(func(packet []byte) bool {
					filtered <- bytes.Clone(packet)

					return true
				}),
			)
			t.Cleanup(func() { assert.NoError(t, listener.Close()) })

			oversized := []byte("abcdef")
			exact := []byte("next")
			for _, packet := range [][]byte{oversized, exact} {
				n, writeErr := sender.WriteTo(packet, receiver.LocalAddr())
				assert.NoError(t, writeErr)
				assert.Equal(t, len(packet), n)
			}

			type acceptResult struct {
				conn net.PacketConn
				err  error
			}
			accepted := make(chan acceptResult, 1)
			go func() {
				conn, _, acceptErr := listener.Accept()
				accepted <- acceptResult{conn: conn, err: acceptErr}
			}()

			var result acceptResult
			select {
			case result = <-accepted:
			case <-time.After(time.Second):
				assert.FailNow(t, "listener did not continue after a truncated datagram")
			}
			if testCase.terminal {
				assert.ErrorIs(t, result.err, testCase.err)

				return
			}
			assert.NoError(t, result.err)
			assert.NotNil(t, result.conn)
			t.Cleanup(func() {
				assert.NoError(t, result.conn.Close())
			})

			buf := make([]byte, receiveLimit)
			assert.NoError(t, result.conn.SetReadDeadline(time.Now().Add(time.Second)))
			wantPrefix := testCase.keepPrefix && !testCase.missingAddr
			if wantPrefix {
				n, _, readErr := result.conn.ReadFrom(buf)
				assert.NoError(t, readErr)
				assert.Equal(t, oversized[:receiveLimit], buf[:n])
				assert.Equal(t, oversized[:receiveLimit], <-filtered)
			}
			n, _, err := result.conn.ReadFrom(buf)
			assert.NoError(t, err)
			assert.Equal(t, exact, buf[:n])
			if !wantPrefix {
				assert.Equal(t, exact, <-filtered)
			}
		})
	}
}

func newCIDAliasTestConn(t *testing.T, l *listener, port int) *PacketConn {
	t.Helper()
	conn := l.newPacketConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	l.connWG.Add(1)
	l.nConns.Add(1)
	l.addresses[conn.address] = conn
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })

	return conn
}

func TestCIDMigrationToOccupiedAddress(t *testing.T) {
	packetListener := &listener{cids: make(map[string]*PacketConn), addresses: make(map[addressKey]*PacketConn)}
	conn := newCIDAliasTestConn(t, packetListener, 1)
	other := newCIDAliasTestConn(t, packetListener, 2)
	addr, ok := other.raddr.Load().(net.Addr)
	assert.True(t, ok)
	assert.ErrorIs(t, conn.SetRemoteAddr(addr), ErrAddressInUse)
	assert.NoError(t, conn.RegisterCID([]byte("cid")))
	assert.ErrorIs(t, conn.SetRemoteAddr(addr), ErrAddressInUse)
	assert.Same(t, conn, packetListener.addresses[conn.address])
	packetListener.datagramRouter = func(buf []byte) (string, bool) { return string(buf), true }
	assert.NoError(t, conn.SetRemoteAddr(addr))
	assert.Equal(t, addr, conn.raddr.Load())
	assert.Same(t, other, packetListener.addresses[keyForAddress(addr)])
	assert.Same(t, conn, packetListener.cids["cid"])
	routed, ok, err := packetListener.getConn(addr, []byte("cid"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Same(t, conn, routed)
	assert.NoError(t, conn.Close())
	assert.Same(t, other, packetListener.addresses[keyForAddress(addr)])
}

func TestPacketConnCIDAliases(t *testing.T) {
	l := &listener{
		cids:      make(map[string]*PacketConn),
		addresses: make(map[addressKey]*PacketConn),
		datagramRouter: func(buf []byte) (string, bool) {
			return string(buf), true
		},
	}
	conn := newCIDAliasTestConn(t, l, 1)
	other := newCIDAliasTestConn(t, l, 2)
	routesTo := func(cid string, want *PacketConn) {
		t.Helper()
		got, ok, err := l.getConn(&net.UDPAddr{Port: 3}, []byte(cid))
		assert.NoError(t, err)
		assert.Equal(t, want != nil, ok)
		assert.Same(t, want, got)
	}

	assert.NoError(t, conn.RegisterCID([]byte("initial")))
	alias := []byte("alias")
	assert.NoError(t, conn.RegisterCIDs([][]byte{alias, alias, nil}))
	alias[0] = 'X'
	routesTo("initial", conn)
	routesTo("alias", conn)
	routesTo("unknown", nil)
	routesTo("", nil)

	assert.NoError(t, other.RegisterCID([]byte("taken")))
	assert.ErrorIs(t, conn.RegisterCIDs([][]byte{[]byte("unused"), []byte("taken")}), ErrCIDInUse)
	routesTo("unused", nil)
	routesTo("alias", conn)
	routesTo("taken", other)
	assert.ErrorIs(t, conn.RegisterCID([]byte("taken")), ErrCIDInUse)
	routesTo("initial", conn)

	conn.UnregisterCID([]byte("taken"))
	conn.UnregisterCID([]byte("alias"))
	conn.UnregisterCID([]byte("alias"))
	routesTo("taken", other)
	routesTo("alias", nil)
	routesTo("initial", conn)
}

// Test datagrams for classifier-driven routing: 'H' is an epoch-0 ClientHello,
// 'E' is a record protected at epoch 1, 'R' is any other handshake record.
func testClassifier(packet []byte) (bool, bool) {
	return packet[0] == 'H', packet[0] == 'E'
}

func TestListenerRoutesClientHelloFromEstablishedAddress(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	network, addr := getConfig()
	pl, err := listenAddr(network, addr, WithDatagramClassifier(testClassifier))
	assert.NoError(t, err)
	ln, ok := pl.(*listener)
	assert.True(t, ok)
	defer func() { assert.NoError(t, ln.Close()) }()

	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5000}
	first, ok, err := ln.getConn(raddr, []byte("H"))
	assert.NoError(t, err)
	assert.True(t, ok)

	// Not established yet: a retransmitted ClientHello stays on the same conn.
	again, ok, err := ln.getConn(raddr, []byte("H"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Same(t, first, again, "retransmitted ClientHello must reach an in-progress conn")

	// Peer completes the handshake: its protected records mark the conn established.
	conn, ok, err := ln.getConn(raddr, []byte("E"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Same(t, first, conn)
	assert.True(t, first.established.Load())

	// A fresh ClientHello from the same address must get a new conn.
	restarted, ok, err := ln.getConn(raddr, []byte("H"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.NotSame(t, first, restarted, "ClientHello from established address must create a new conn")
	assert.False(t, first.closing.Load(), "old conn must stay open when the new ClientHello arrives")

	// Address route now belongs to the new conn; ordinary traffic goes there.
	conn, ok, err = ln.getConn(raddr, []byte("R"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Same(t, restarted, conn)

	// Closing the old conn must not remove the new conn's address route.
	assert.NoError(t, first.Close())
	conn, ok, err = ln.getConn(raddr, []byte("R"))
	assert.NoError(t, err)
	assert.True(t, ok)
	assert.Same(t, restarted, conn)
	assert.NoError(t, restarted.Close())
}

func TestListenerKeepsNonEstablishedAddressRoute(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	report := test.CheckRoutines(t)
	defer report()

	network, addr := getConfig()
	pl, err := listenAddr(network, addr, WithDatagramClassifier(testClassifier))
	assert.NoError(t, err)
	ln, ok := pl.(*listener)
	assert.True(t, ok)
	defer func() { assert.NoError(t, ln.Close()) }()

	raddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5001}
	first, _, err := ln.getConn(raddr, []byte("H"))
	assert.NoError(t, err)
	for range 3 {
		conn, ok, getErr := ln.getConn(raddr, []byte("H"))
		assert.NoError(t, getErr)
		assert.True(t, ok)
		assert.Same(t, first, conn, "ClientHello retransmissions before establishment must not create conns")
	}
	conn, _, err := ln.getConn(raddr, []byte("R"))
	assert.NoError(t, err)
	assert.Same(t, first, conn)
	assert.NoError(t, first.Close())
}
