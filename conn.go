// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

// Package dtls implements Datagram Transport Layer Security (DTLS) 1.2 and 1.3.
package dtls

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	dtlsciphersuite "github.com/pion/dtls/v4/internal/ciphersuite"
	"github.com/pion/dtls/v4/internal/closer"
	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	"github.com/pion/dtls/v4/internal/ech"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsflight "github.com/pion/dtls/v4/internal/flight"
	dtlsflight12 "github.com/pion/dtls/v4/internal/flight/flight12"
	dtlsflight13 "github.com/pion/dtls/v4/internal/flight/flight13"
	dtlsfragmentbuffer "github.com/pion/dtls/v4/internal/fragmentbuffer"
	dtlshandshake "github.com/pion/dtls/v4/internal/handshake"
	"github.com/pion/dtls/v4/internal/negotiation"
	idtlsnet "github.com/pion/dtls/v4/internal/net"
	"github.com/pion/dtls/v4/internal/net/udp"
	"github.com/pion/dtls/v4/internal/recordwire"
	dtlsrrc "github.com/pion/dtls/v4/internal/rrc"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/internal/util"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/pion/dtls/v4/pkg/protocol/recordlayer"
	"github.com/pion/logging"
	"github.com/pion/transport/v5/deadline"
	"github.com/pion/transport/v5/netctx"
	"github.com/pion/transport/v5/replaydetector"
)

const (
	// defaultReceiveBufferSize is the default size of the buffers used to
	// receive datagrams. Overridable via WithReceiveBufferSize.
	defaultReceiveBufferSize = 8192
	// Default replay protection window is specified by RFC 6347 Section 4.1.2.6.
	defaultReplayProtectionWindow = 64
	maxPlaintextRecordLen         = 1 << 14
	maxCIDInnerPlaintextLen       = maxPlaintextRecordLen
	maxDTLS13InnerPlaintextLen    = maxPlaintextRecordLen + 1
	// maxAppDataPacketQueueSize is the maximum number of app data packets we will.
	// enqueue before the handshake is completed.
	maxAppDataPacketQueueSize = 100
)

var (
	errRecordAuthentication = errors.New("record authentication failed")
	errRecordOperational    = errors.New("record protection operational failure")
)

func operationalProtectionError(err error) error {
	return fmt.Errorf("%w: %w", errRecordOperational, err)
}

func invalidKeyingLabels() map[string]bool {
	return map[string]bool{
		"client finished": true,
		"server finished": true,
		"master secret":   true,
		"key expansion":   true,
	}
}

type addrPkt struct {
	rAddr               net.Addr
	data                []byte
	datagramContainsCID bool
	pendingCID          bool
}

// readBufferLease owns a recyclable read buffer for one datagram-processing
// call. Anything retained beyond that call must take an exact owned copy.
type readBufferLease struct {
	conn                 *Conn
	pool                 *sync.Pool
	recyclableReadBuffer *[]byte
	datagramContainsCID  bool
	pendingCID           bool
}

func (w *readBufferLease) enqueue(packet addrPkt) bool {
	packet.datagramContainsCID = w.datagramContainsCID
	packet.pendingCID = w.pendingCID && protocol.IsDTLS13Ciphertext(protocol.ContentType(packet.data[0]))

	return w.conn.enqueueEncryptedPackets(packet)
}

func (w *readBufferLease) releaseReadBuffer() {
	readBuffer := w.recyclableReadBuffer
	w.recyclableReadBuffer = nil
	if readBuffer != nil && w.pool != nil {
		w.pool.Put(readBuffer)
	}
}

type incomingPacketState struct {
	raw               []byte
	content           []byte
	contentType       protocol.ContentType
	number            protocol.RecordNumber
	markPacketAsValid func() bool
	originalCID       bool
}

type packetOutcome struct {
	containsHandshake     bool
	retransmit            bool
	retransmitStart       bool
	clientHelloRetransmit bool
	receivedACK           *protocol.ACK
	responseAlert         *alert.Alert
}

type datagramProcessingSummary struct {
	containsHandshake     bool
	retransmit            bool
	retransmitStart       bool
	clientHelloRetransmit bool
	receivedACKs          []protocol.ACK
}

type readLoopErrorAction uint8

const (
	readLoopStop readLoopErrorAction = iota
	readLoopContinue
	readLoopDeliverAndContinue
	readLoopCloseAndStop
)

type handshakeStart struct {
	flight12  dtlsflight12.Flight
	flight13  dtlsflight13.Flight
	fsmState  dtlshandshake.State
	flights   []*dtlsflight.Outbound
	postSetup func(context.Context)
}

type handshakeConn struct {
	conn *Conn
}

func (c handshakeConn) Notify(ctx context.Context, level alert.Level, desc alert.Description) error {
	return c.conn.notify(ctx, level, desc)
}

func (c handshakeConn) WritePackets(ctx context.Context, pkts []*dtlsflight.Outbound) (*dtlshandshake.WriteResult, error) {
	c.conn.publishHandshakeState()

	return c.conn.writePacketsWithResult(ctx, pkts)
}

func (c handshakeConn) RecvHandshake() <-chan dtlshandshake.RecvHandshakeState {
	c.conn.publishHandshakeState()

	return c.conn.recvHandshake()
}

func (c handshakeConn) SetLocalEpoch(epoch uint64) {
	c.conn.setLocalEpoch(epoch)
}

func (c handshakeConn) CommitLocalKeyUpdate(generation *dtlsstate.TrafficGeneration) error {
	return c.conn.commitLocalKeyUpdate(generation)
}

func (c handshakeConn) TakePendingACKs() []protocol.RecordNumber {
	return c.conn.takePendingACKs()
}

func (c handshakeConn) HandleQueuedPackets(ctx context.Context) error {
	return c.conn.handleQueuedPackets(ctx)
}

func (c handshakeConn) SessionKey() []byte {
	return c.conn.sessionKey()
}

func adaptFlightConn(conn *Conn) dtlsflight.Conn {
	if conn == nil {
		return nil
	}

	return handshakeConn{conn}
}

func srvCliStr(isClient bool) string {
	if isClient {
		return "client"
	}

	return "server"
}

// Conn represents a DTLS connection.
type Conn struct {
	lock           sync.RWMutex                       // Internal lock (must not be public)
	nextConn       netctx.PacketConn                  // Embedded Conn, typically a udpconn we read/write from
	nonBlock       netctx.NonBlockWritePacketConn     // Non-blocking writer of the raw conn (if any)
	packetConn     *udp.PacketConn                    // Listener CID and address routing.
	fragmentBuffer *dtlsfragmentbuffer.FragmentBuffer // out-of-order and missing fragment handling
	handshakeCache *dtlsflight.Cache                  // caching of handshake messages for verifyData generation
	pendingACKs    []protocol.RecordNumber
	pendingCIDACKs map[protocol.RecordNumber]uint16
	decrypted      chan any // Decrypted Application Data or error, pull by calling `Read`
	rAddr          net.Addr
	state          dtlsstate.Active // active DTLS version state

	maximumTransmissionUnit int
	paddingLengthGenerator  func(uint) uint
	readBufferPool          *sync.Pool

	handshakeEstablished *dtlshandshake.Establishment
	handshakeMutex       sync.Mutex
	handshakeDone        chan struct{}
	handshakeLoops       *sync.WaitGroup
	handshakeSnapshot    atomic.Pointer[State]
	exporting            atomic.Bool
	writeLock            sync.Mutex

	encryptedPackets []addrPkt
	replayPending    atomic.Bool // Queued records wait for their epoch's handshake to finish
	earlyData        [][]byte    // Pre-handshake DTLS 1.2 application data
	hasEarlyData     atomic.Bool // Skip locking in Read when earlyData is empty

	connectionClosedByUser bool
	closeLock              sync.Mutex
	closed                 *closer.Closer
	// closeNotifyReceived is set when the peer ends the connection with
	// close_notify, as opposed to a fatal alert or an internal failure.
	closeNotifyReceived atomic.Bool

	readDeadline  *deadline.Deadline
	writeDeadline *deadline.Deadline

	log logging.LeveledLogger

	reading               chan struct{}
	handshakeRecv         chan dtlshandshake.RecvHandshakeState
	detached              *DetachedConn
	cancelHandshaker      func()
	cancelHandshakeReader func()

	fsm dtlshandshake.FSM

	replayProtectionWindow uint

	handshakeConfig *dtlsconfig.HandshakeConfig

	cidPathMigrationPolicy CIDPathMigrationPolicy
	registeredLocalCID     []byte
	registeredReceiveCIDs  *dtlsstate.CIDReceiveSet
	rrc                    dtlsrrc.Manager
}

// createConn creates a new DTLS connection.
// Caller is responsible for validating the config before calling this function.
func createConn(nextConn net.PacketConn, rAddr net.Addr, config *dtlsConfig, isClient bool, resumeState dtlsstate.Active) (*Conn, error) {
	if nextConn == nil {
		return nil, dtlserrors.ErrNilNextConn
	}

	configValues, err := newConnConfigValues(config)
	if err != nil {
		return nil, err
	}

	handshakeConfig := newHandshakeConfig(config, configValues, resumeState)
	conn := newConn(nextConn, rAddr, configValues, handshakeConfig, isClient)

	conn.setRemoteEpoch(0)
	conn.setLocalEpoch(0)

	return conn, nil
}

func newConn(nextConn net.PacketConn, rAddr net.Addr, configValues connConfigValues, handshakeConfig *dtlsconfig.HandshakeConfig, isClient bool) *Conn {
	conn := &Conn{
		rAddr:                   rAddr,
		handshakeConfig:         handshakeConfig,
		fragmentBuffer:          dtlsfragmentbuffer.New(),
		handshakeCache:          dtlsflight.NewCache(),
		maximumTransmissionUnit: configValues.maximumTransmissionUnit,
		paddingLengthGenerator:  configValues.paddingLengthGenerator,
		cidPathMigrationPolicy:  configValues.cidPathMigrationPolicy,
		readBufferPool:          readBufferPoolForSize(configValues.receiveBufferSize),

		decrypted: make(chan any, 1),
		log:       configValues.logger,

		readDeadline:  deadline.New(),
		writeDeadline: deadline.New(),

		reading:               make(chan struct{}, 1),
		handshakeRecv:         make(chan dtlshandshake.RecvHandshakeState),
		handshakeEstablished:  dtlshandshake.NewEstablishment(),
		closed:                closer.NewCloser(),
		cancelHandshaker:      func() {},
		cancelHandshakeReader: func() {},

		replayProtectionWindow: uint(configValues.replayProtectionWindow), //nolint:gosec // G115

		state: dtlsstate.NewActive(isClient),
	}
	dtlsstate.CommonState(conn.state).ServerName = handshakeConfig.ServerName
	if verify := handshakeConfig.VerifyConnection; verify != nil {
		handshakeConfig.VerifyConnection = func(state dtlsstate.Active) error {
			conn.publishHandshakeState()

			return verify(state)
		}
	}
	if verify := handshakeConfig.VerifyPeerCertificate; verify != nil {
		handshakeConfig.VerifyPeerCertificate = func(certs [][]byte, chains [][]*x509.Certificate) error {
			conn.publishHandshakeState()

			return verify(certs, chains)
		}
	}
	if nextConn != nil {
		conn.nextConn = netctx.NewPacketConn(nextConn)
		conn.packetConn, _ = nextConn.(*udp.PacketConn)
		if conn.cidPathMigrationPolicy == CIDPathMigrationRRC || conn.cidPathMigrationPolicy == CIDPathMigrationUnsafe {
			conn.nextConn = newPathTransport(conn, conn.nextConn)
		} else if nb, ok := nextConn.(netctx.NonBlockWritePacketConn); ok {
			conn.nonBlock = nb
		}
	}

	return conn
}

// Handshake runs the client or server DTLS handshake
// protocol if it has not yet been run.
//
// Most uses of this package need not call Handshake explicitly: the
// first [Conn.Read] or [Conn.Write] will call it automatically.
//
// For control over canceling or setting a timeout on a handshake, use
// [Conn.HandshakeContext].
func (c *Conn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

// HandshakeContext runs the client or server DTLS handshake
// protocol if it has not yet been run.
//
// The provided Context must be non-nil. If the context is canceled before
// the handshake is complete, the handshake is interrupted and an error is returned.
// Once the handshake has completed, cancellation of the context will not affect the
// connection.
// Connection read and write deadlines also apply to the corresponding handshake
// I/O, independently of the context deadline.
//
// Most uses of this package need not call HandshakeContext explicitly: the
// first [Conn.Read] or [Conn.Write] will call it automatically.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	if c.isHandshakeCompletedSuccessfully() {
		return nil
	}

	defer c.configureECHKeyCallback(ctx)()

	handshakeDone := make(chan struct{})
	defer close(handshakeDone)
	c.closeLock.Lock()
	c.handshakeDone = handshakeDone
	c.closeLock.Unlock()

	start, err := c.prepareHandshakeStart(ctx)
	if err != nil {
		return err
	}

	common := dtlsstate.CommonState(c.state)
	c.handshakeConfig.LocalCipherSuites = filterCipherSuitesForVersion(c.handshakeConfig.LocalCipherSuites, common.LocalVersion)
	if len(c.handshakeConfig.LocalCipherSuites) == 0 {
		return dtlserrors.ErrNoAvailableCipherSuites
	}

	if err := c.handshake(ctx, start); err != nil {
		if !c.isHandshakeCompletedSuccessfully() {
			common.SetSRTPProtectionProfile(0)
		}

		return err
	}

	if common.LocalVersion == protocol.Version1_3 {
		c.log.Trace("Handshake DTLS 1.3 Completed")
	} else {
		c.log.Trace("Handshake Completed")
	}

	return nil
}

func (c *Conn) configureECHKeyCallback(ctx context.Context) func() {
	getter := c.handshakeConfig.GetECHKeys
	if getter == nil {
		return func() {}
	}
	callbackCtx, cancel := context.WithCancel(ctx)
	c.handshakeConfig.GetECHKeys = func(info *dtlsconfig.ClientHelloInfo) ([]ech.Key, error) {
		info.Context = func() context.Context { return callbackCtx }
		info.Conn = c

		return getter(info)
	}

	return func() {
		cancel()
		c.handshakeConfig.GetECHKeys = getter
	}
}

// prepareHandshakeStart negotiates the DTLS version and decides how the FSM should start.
//
// There are three modes for the version:
// - DTLS 1.2 only
// - DTLS 1.3 only
// - Dual-stack (this mode sends or read handshake messages without starting a FSM)
//
// In dual-stack client mode, flights holds the already-sent ClientHello. If
// DTLS 1.3 is selected, the DTLS 1.3 FSM imports those packets into its
// transcript.
func (c *Conn) prepareHandshakeStart(ctx context.Context) (handshakeStart, error) {
	if dtlsstate.CommonState(c.state).IsClient {
		if err := c.handshakeConfig.ValidateECHVersions(); err != nil {
			return handshakeStart{}, err
		}
	}
	if resumed := c.handshakeConfig.ResumeState; resumed != nil {
		c.lock.Lock()
		defer c.lock.Unlock()
		c.state = resumed
		start := handshakeStart{fsmState: dtlshandshake.StateFinished}
		if dtlsstate.CommonState(resumed).IsClient {
			start.flight12, start.flight13 = dtlsflight12.Flight5, dtlsflight13.Flight5
		} else {
			start.flight12, start.flight13 = dtlsflight12.Flight6, dtlsflight13.Flight4
		}

		return start, c.registerLocalCID()
	}
	if c.handshakeConfig.MaxVersion == protocol.Version1_2 {
		start := c.prepareHandshakeStart12()
		c.lock.Lock()
		defer c.lock.Unlock()

		return start, c.registerLocalCID()
	}
	if c.handshakeConfig.MinVersion == protocol.Version1_3 {
		return c.prepareHandshakeStart13(), nil
	}
	if dtlsstate.CommonState(c.state).IsClient {
		return c.prepareDualStackClientHandshakeStart(ctx)
	}

	return c.prepareDualStackServerHandshakeStart(ctx)
}

func (c *Conn) prepareHandshakeStart12() handshakeStart {
	isClient := dtlsstate.CommonState(c.state).IsClient
	state := dtlsstate.Activate12(c.state)
	c.state = state
	state.LocalVersion = protocol.Version1_2
	if isClient {
		return handshakeStart{flight12: dtlsflight12.Flight1, fsmState: dtlshandshake.StatePreparing}
	}

	return handshakeStart{flight12: dtlsflight12.Flight0, fsmState: dtlshandshake.StatePreparing}
}

func (c *Conn) prepareHandshakeStart13() handshakeStart {
	state := dtlsstate.Activate13(c.state)
	c.state = state
	state.LocalVersion = protocol.Version1_3
	if state.IsClient {
		return handshakeStart{flight13: dtlsflight13.Flight1, fsmState: dtlshandshake.StatePreparing}
	}

	return handshakeStart{flight13: dtlsflight13.Flight0, fsmState: dtlshandshake.StatePreparing}
}

func (c *Conn) prepareDualStackClientHandshakeStart(ctx context.Context) (handshakeStart, error) {
	initialFlights, err := c.negotiateVersionClient(ctx)
	if err != nil {
		return handshakeStart{}, err
	}

	return handshakeStart{flight12: dtlsflight12.Flight1, flight13: dtlsflight13.Flight1, fsmState: dtlshandshake.StateWaiting, flights: initialFlights, postSetup: func(ctx context.Context) { c.primeHandshakeRecv(ctx) }}, nil
}

func (c *Conn) prepareDualStackServerHandshakeStart(ctx context.Context) (handshakeStart, error) {
	err := c.negotiateVersionServer(ctx)
	if err != nil {
		return handshakeStart{}, err
	}

	return handshakeStart{
		flight12:  dtlsflight12.Flight0,
		flight13:  dtlsflight13.Flight0,
		fsmState:  dtlshandshake.StatePreparing,
		postSetup: func(ctx context.Context) { c.primeHandshakeRecv(ctx) },
	}, nil
}

func dialWithConfig(network string, rAddr *net.UDPAddr, config *dtlsConfig) (*Conn, error) {
	// net.ListenUDP is used rather than net.DialUDP as the latter prevents the
	// use of net.PacketConn.WriteTo.
	// https://github.com/golang/go/blob/ce5e37ec21442c6eb13a43e68ca20129102ebac0/src/net/udpsock_posix.go#L115
	pConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}

	return clientWithConfig(pConn, rAddr, config)
}

// Dial connects to the given network address and establishes a DTLS connection on top.
func Dial(network string, rAddr *net.UDPAddr, opts ...ClientOption) (*Conn, error) {
	config, err := buildClientConfig(opts...)
	if err != nil {
		return nil, err
	}

	return dialWithConfig(network, rAddr, config)
}

func clientWithConfig(conn net.PacketConn, rAddr net.Addr, config *dtlsConfig) (*Conn, error) {
	if config == nil {
		return nil, dtlserrors.ErrNoConfigProvided
	}

	if err := validateConfig(config); err != nil {
		return nil, err
	}

	return createConn(conn, rAddr, config, true, nil)
}

// Client establishes a DTLS connection over an existing packet connection.
func Client(conn net.PacketConn, raddr net.Addr, opts ...ClientOption) (*Conn, error) {
	config, err := buildClientConfig(opts...)
	if err != nil {
		return nil, err
	}

	return clientWithConfig(conn, raddr, config)
}

func serverWithConfig(conn net.PacketConn, rAddr net.Addr, config *dtlsConfig) (*Conn, error) {
	if config == nil {
		return nil, dtlserrors.ErrNoConfigProvided
	}
	if config.OnConnectionAttempt != nil {
		if err := config.OnConnectionAttempt(rAddr); err != nil {
			return nil, err
		}
	}

	return createConn(conn, rAddr, config, false, nil)
}

// Server establishes a server-side DTLS connection over an existing packet connection.
func Server(conn net.PacketConn, raddr net.Addr, opts ...ServerOption) (*Conn, error) {
	config, err := buildServerConfig(opts...)
	if err != nil {
		return nil, err
	}

	if err := validateConfig(config); err != nil {
		return nil, err
	}

	return serverWithConfig(conn, raddr, config)
}

// Read reads data from the connection.
// Before the handshake completes, Read also performs handshake reads and writes.
// Set both read and write deadlines (or use SetDeadline) to bound that I/O,
// or call HandshakeContext explicitly. Deadlines are not reset after the handshake.
func (c *Conn) Read(buff []byte) (n int, err error) {
	if err := c.Handshake(); err != nil {
		return 0, err
	}

	select {
	case <-c.readDeadline.Done():
		return 0, dtlserrors.ErrDeadlineExceeded
	default:
	}

	// Early data was received before anything in decrypted.
	if data, ok := c.popEarlyData(); ok {
		n, _, err := c.readQueued(buff, data, true)

		return n, err
	}

	for {
		select {
		case <-c.closed.Done():
			return c.readAfterClose(buff)
		case <-c.readDeadline.Done():
			return 0, dtlserrors.ErrDeadlineExceeded
		case out, ok := <-c.decrypted:
			if n, handled, err := c.readQueued(buff, out, ok); handled {
				return n, err
			}
		}
	}
}

// readAfterClose is called once the connection is closed. A record queued
// before the peer's close_notify is still valid (RFC 8446 Section 6.1) and is
// returned first. decrypted holds at most one record, so one receive is enough.
func (c *Conn) readAfterClose(buff []byte) (int, error) {
	if c.closedByCloseNotify() {
		select {
		case out, ok := <-c.decrypted:
			if n, handled, err := c.readQueued(buff, out, ok); handled {
				return n, err
			}
		default:
		}
	}

	return 0, io.EOF
}

// readQueued handles a value taken from decrypted. Once the connection is
// closed, application data is handed out only if the peer closed it with
// close_notify. After a fatal alert, an internal failure or a local Close it
// is dropped and Read returns io.EOF.
func (c *Conn) readQueued(buff []byte, out any, ok bool) (int, bool, error) {
	if !ok || (c.isConnectionClosed() && !c.closedByCloseNotify()) {
		return 0, true, io.EOF
	}

	return copyDecrypted(buff, out)
}

// queueEarlyData buffers pre-handshake DTLS 1.2 data without blocking Finished.
// Excess records are discarded under RFC 6347 Section 4.1.
// The reader is paused at handshake completion.
func (c *Conn) queueEarlyData(data []byte) bool {
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 || c.isHandshakeCompletedSuccessfully() {
		return false
	}

	c.lock.Lock()
	defer c.lock.Unlock()
	if c.isHandshakeCompletedSuccessfully() {
		return false
	}
	if len(c.earlyData) < maxAppDataPacketQueueSize {
		c.earlyData = append(c.earlyData, data)
		c.hasEarlyData.Store(true)
	} else {
		c.log.Debug("discarded application data received before the handshake completed")
	}

	return true
}

// popEarlyData returns the oldest application data received before the
// handshake completed.
func (c *Conn) popEarlyData() ([]byte, bool) {
	if !c.hasEarlyData.Load() {
		return nil, false
	}

	c.lock.Lock()
	defer c.lock.Unlock()
	if len(c.earlyData) == 0 {
		return nil, false
	}
	data := c.earlyData[0]
	c.earlyData[0] = nil
	c.earlyData = c.earlyData[1:]
	if len(c.earlyData) == 0 {
		c.earlyData = nil
		c.hasEarlyData.Store(false)
	}

	return data, true
}

// closedByCloseNotify reports whether the peer ended the connection with
// close_notify and it was not closed locally.
func (c *Conn) closedByCloseNotify() bool {
	c.closeLock.Lock()
	defer c.closeLock.Unlock()

	return c.closeNotifyReceived.Load() && !c.connectionClosedByUser
}

func copyDecrypted(buff []byte, out any) (int, bool, error) {
	switch val := out.(type) {
	case ([]byte):
		if len(buff) < len(val) {
			return 0, true, dtlserrors.ErrBufferTooSmall
		}
		copy(buff, val)

		return len(val), true, nil
	case (error):
		return 0, true, val
	}

	return 0, false, nil
}

// Write writes len(payload) bytes from payload to the DTLS connection.
// Before the handshake completes, Write also performs handshake reads and writes.
// Set both read and write deadlines (or use SetDeadline) to bound that I/O,
// or call HandshakeContext explicitly. Deadlines are not reset after the handshake.
func (c *Conn) Write(payload []byte) (int, error) {
	if c.isConnectionClosed() {
		return 0, ErrConnClosed
	}

	select {
	case <-c.writeDeadline.Done():
		return 0, dtlserrors.ErrDeadlineExceeded
	default:
	}

	if err := c.Handshake(); err != nil {
		return 0, err
	}

	ctx := c.writeDeadline.Context()

	err := c.writeApplicationData(ctx, []*dtlsflight.Outbound{
		c.newApplicationDataPacket(payload),
	})

	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return 0, dtlserrors.ErrDeadlineExceeded
	}
	if err != nil {
		return 0, err
	}

	return len(payload), nil
}

func (c *Conn) newApplicationDataPacket(payload []byte) *dtlsflight.Outbound {
	return &dtlsflight.Outbound{
		Content: &protocol.ApplicationData{
			// The DTLS 1.3 FSM may retain this packet after Write returns on
			// cancellation, so take ownership before queueing it.
			Data: bytes.Clone(payload),
		},
		Protection: dtlsflight.ProtectionCiphertext,
	}
}

// KeyUpdateOptions controls a DTLS 1.3 application traffic-key update.
type KeyUpdateOptions struct {
	// RequestPeerUpdate asks the peer to update its sending keys in response.
	RequestPeerUpdate bool
}

// UpdateKeys requests a DTLS 1.3 application traffic-key update. It returns
// only after the peer acknowledges the KeyUpdate and the next local write
// generation has been committed.
func (c *Conn) UpdateKeys(ctx context.Context, options KeyUpdateOptions) error {
	updater, err := c.keyUpdateFSM(ctx)
	if err != nil {
		return err
	}
	request := handshake.KeyUpdateNotRequested
	if options.RequestPeerUpdate {
		request = handshake.KeyUpdateRequested
	}

	operationCtx, cancel := c.contextWithCloseAndWriteDeadline(ctx)
	defer cancel()

	return c.normalizeKeyUpdateError(ctx, operationCtx, updater.UpdateKeys(operationCtx, request))
}

func (c *Conn) keyUpdateFSM(ctx context.Context) (dtlshandshake.KeyUpdater, error) {
	if c.isConnectionClosed() {
		return nil, ErrConnClosed
	}
	select {
	case <-c.writeDeadline.Done():
		return nil, dtlserrors.ErrDeadlineExceeded
	default:
	}
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if dtlsstate.CommonState(c.state).LocalVersion != protocol.Version1_3 {
		return nil, dtlserrors.ErrUnsupportedProtocolVersion
	}

	updater, ok := c.fsm.(dtlshandshake.KeyUpdater)
	if !ok {
		return nil, dtlserrors.ErrInvalidInternalState
	}

	return updater, nil
}

func (c *Conn) normalizeKeyUpdateError(ctx, operationCtx context.Context, err error) error {
	if errors.Is(err, context.Canceled) {
		switch {
		case c.isConnectionClosed():
			return ErrConnClosed
		case errors.Is(context.Cause(operationCtx), context.DeadlineExceeded):
			return dtlserrors.ErrDeadlineExceeded
		case ctx.Err() != nil:
			return ctx.Err()
		}
	}

	return err
}

func (c *Conn) writeApplicationData(ctx context.Context, pkts []*dtlsflight.Outbound) error {
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
		writer, ok := c.fsm.(dtlshandshake.ApplicationDataWriter)
		if !ok {
			return dtlserrors.ErrInvalidInternalState
		}

		return writer.WriteApplicationData(ctx, pkts)
	}

	epoch := dtlsstate.CommonState(c.state).LocalEpoch()
	for _, pkt := range pkts {
		pkt.Epoch = epoch
	}
	_, err := c.writePacketsWithResult(ctx, pkts)

	return err
}

// Close closes the connection.
func (c *Conn) Close() error {
	err := c.close(true)
	if c.detached != nil {
		c.detached.terminate(ErrConnClosed, false)
	}
	c.closeLock.Lock()
	handshakeDone := c.handshakeDone
	c.closeLock.Unlock()
	if handshakeDone != nil {
		<-handshakeDone
	}

	return err
}

// ConnectionState returns basic DTLS details about the connection.
// During a handshake it returns the latest published handshake snapshot.
// Note that this replaced the `Export` function of v1.
func (c *Conn) ConnectionState() (State, bool) {
	if c.handshakeEstablished != nil && !c.isHandshakeCompletedSuccessfully() {
		snapshot := c.handshakeSnapshot.Load()
		if snapshot == nil {
			return State{}, false
		}
		state := *snapshot
		state.PeerCertificates = util.CloneByteSlices(snapshot.PeerCertificates)
		state.IdentityHint = bytes.Clone(snapshot.IdentityHint)
		state.SessionID = bytes.Clone(snapshot.SessionID)
		if snapshot.KeyUsage != nil {
			usage := *snapshot.KeyUsage
			state.KeyUsage = &usage
		}

		return state, true
	}
	c.writeLock.Lock()
	defer c.writeLock.Unlock()
	c.lock.RLock()
	defer c.lock.RUnlock()
	state, err := generateState(c.state)
	if err != nil {
		return State{}, false
	}
	if state13, ok := c.state.(*dtlsstate.State13); ok && c.handshakeEstablished != nil && c.isHandshakeCompletedSuccessfully() {
		state.state13 = snapshotState13(state13)
	}

	return *state, true
}

// Called by the handshake owner at flight boundaries and before verification
// callbacks. Readers never inspect the mutable handshake state directly.
func (c *Conn) publishHandshakeState() {
	if c.isHandshakeCompletedSuccessfully() {
		return
	}
	state, err := generateState(c.state)
	if err == nil {
		c.handshakeSnapshot.Store(state)
	}
}

// SelectedSRTPProtectionProfile returns the selected SRTPProtectionProfile.
func (c *Conn) SelectedSRTPProtectionProfile() (SRTPProtectionProfile, bool) {
	profile := dtlsstate.CommonState(c.state).SRTPProtectionProfile()
	if profile == 0 {
		return 0, false
	}

	return profile, true
}

// RemoteSRTPMasterKeyIdentifier returns the MasterKeyIdentifier value from the use_srtp.
func (c *Conn) RemoteSRTPMasterKeyIdentifier() ([]byte, bool) {
	common := dtlsstate.CommonState(c.state)
	if profile := common.SRTPProtectionProfile(); profile == 0 {
		return nil, false
	}

	return bytes.Clone(common.RemoteSRTPMasterKeyIdentifier), true
}

func (c *Conn) writePackets(ctx context.Context, pkts []*dtlsflight.Outbound) error {
	_, err := c.writePacketsWithResult(ctx, pkts)

	return err
}

func (c *Conn) writePacketsWithResult(ctx context.Context, pkts []*dtlsflight.Outbound) (*dtlshandshake.WriteResult, error) {
	c.writeLock.Lock()
	defer c.writeLock.Unlock()

	return c.writePacketsWithResultLocked(ctx, pkts)
}

func (c *Conn) writePacketsWithResultLocked(ctx context.Context, pkts []*dtlsflight.Outbound) (*dtlshandshake.WriteResult, error) {
	datagrams, rAddr, err := c.prepareRawPacketsTracked(pkts)
	if err != nil {
		return nil, err
	}

	result := &dtlshandshake.WriteResult{}
	if c.detached != nil {
		if len(datagrams) == 0 {
			return result, nil
		}
		raw := make([][]byte, len(datagrams))
		for i := range datagrams {
			raw[i] = datagrams[i].raw
			result.TrackedRecords = append(result.TrackedRecords, datagrams[i].tracked...)
		}
		c.detached.publishDatagrams(raw, rAddr)

		return result, nil
	}
	for _, datagram := range datagrams {
		if err = c.writeDatagram(ctx, datagram.raw, rAddr); err != nil {
			if errors.Is(err, context.Canceled) && c.isConnectionClosed() {
				return nil, ErrConnClosed
			}

			return nil, netError(err)
		}
		result.TrackedRecords = append(result.TrackedRecords, datagram.tracked...)
	}

	return result, nil
}

func (c *Conn) writeDatagram(ctx context.Context, b []byte, addr net.Addr) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if c.isHandshakeCompletedSuccessfully() {
		if c.nonBlock != nil {
			if _, done, err := c.nonBlock.WriteToNonBlock(b, addr); done {
				return err
			}
		}
	}

	parentCtx := ctx
	if !c.isConnectionClosed() {
		closeCtx, cancelClose := c.contextWithClose(ctx)
		defer cancelClose()
		parentCtx = closeCtx
	}

	writeCtx, cancel := c.contextWithHandshakeDeadline(parentCtx, c.writeDeadline)
	defer cancel()

	err := writeCtx.Err()
	if err == nil {
		_, err = c.nextConn.WriteToContext(writeCtx, b, addr)
	}
	if errors.Is(err, context.Canceled) {
		return context.Cause(writeCtx)
	}

	return err
}

// contextWithHandshakeDeadline applies a directional deadline only while the
// initial handshake is in progress.
func (c *Conn) contextWithHandshakeDeadline(ctx context.Context, d *deadline.Deadline) (context.Context, context.CancelFunc) {
	if c.isHandshakeCompletedSuccessfully() {
		return ctx, func() {}
	}
	ioCtx, cancel := context.WithCancelCause(ctx)
	expire := func() {
		if !c.isHandshakeCompletedSuccessfully() {
			cancel(context.DeadlineExceeded)
		}
	}
	stop := context.AfterFunc(d.Context(), expire)
	if d.Err() != nil {
		expire()
	}

	return ioCtx, func() {
		stop()
		cancel(context.Canceled)
	}
}

func (c *Conn) readDatagram(ctx context.Context, b []byte) (int, net.Addr, error) {
	for {
		readCtx, cancel := c.contextWithHandshakeDeadline(ctx, c.readDeadline)
		err := readCtx.Err()
		var n int
		var addr net.Addr
		if err == nil {
			n, addr, err = c.nextConn.ReadFromContext(readCtx, b)
		}
		deadlineCanceled := errors.Is(err, context.Canceled) && ctx.Err() == nil &&
			errors.Is(context.Cause(readCtx), context.DeadlineExceeded)
		if errors.Is(err, context.Canceled) && ctx.Err() == nil {
			err = context.Cause(readCtx)
		}
		cancel()
		if n == 0 && deadlineCanceled && c.isHandshakeCompletedSuccessfully() {
			continue
		}

		return n, addr, err
	}
}

type preparedDatagram struct {
	raw     []byte
	tracked []dtlshandshake.SentHandshakeRecord
}

func (c *Conn) prepareRawPacketsTracked(pkts []*dtlsflight.Outbound) ([]preparedDatagram, net.Addr, error) {
	c.lock.Lock()
	defer c.lock.Unlock()

	records, err := c.prepareRecordsTracked(pkts)
	if err != nil {
		return nil, nil, err
	}
	if len(records) == 0 {
		return nil, nil, nil
	}

	return c.compactPreparedRecords(records), c.rAddr, nil
}

func (c *Conn) prepareRecordsTracked(pkts []*dtlsflight.Outbound) ([]preparedRecord, error) {
	var records []preparedRecord
	for _, pkt := range pkts {
		prepared, err := c.prepareOutbound(pkt)
		if err != nil {
			return nil, err
		}
		records = append(records, prepared...)
	}

	return records, nil
}

func (c *Conn) prepareOutbound(outbound *dtlsflight.Outbound) ([]preparedRecord, error) {
	if outbound == nil || outbound.Content == nil || !validProtection(outbound.Protection) {
		return nil, dtlserrors.ErrInvalidPacket
	}
	if dtlsHandshake, ok := outbound.Content.(*handshake.Handshake); ok {
		if err := c.cacheHandshake(outbound, dtlsHandshake); err != nil {
			return nil, err
		}
		if err := c.registerLocalCID(); err != nil {
			return nil, err
		}

		return c.prepareHandshakeRecords(outbound, dtlsHandshake)
	}

	raw, err := c.prepareRecord(outbound)
	if err != nil {
		return nil, err
	}

	return []preparedRecord{{raw: raw}}, nil
}

func (c *Conn) cacheHandshake(outbound *dtlsflight.Outbound, dtlsHandshake *handshake.Handshake) error {
	if outbound.HandshakeFragments != nil {
		return nil
	}
	handshakeRaw, err := dtlsHandshake.Marshal()
	if err != nil {
		return err
	}

	c.log.Tracef("[handshake:%v] -> %s (epoch: %d, seq: %d)", srvCliStr(dtlsstate.CommonState(c.state).IsClient), dtlsHandshake.Header.Type.String(), outbound.Epoch, dtlsHandshake.Header.MessageSequence)

	return c.pushHandshake(handshakeRaw, outbound.Epoch, dtlsHandshake.Header.MessageSequence, dtlsHandshake.Header.Type, dtlsstate.CommonState(c.state).IsClient)
}

func (c *Conn) contextWithClose(ctx context.Context) (context.Context, context.CancelFunc) {
	closeCtx, cancel := context.WithCancelCause(ctx)

	detachLifetime := context.AfterFunc(c.closed, func() {
		err := c.closed.Err()
		if err == nil {
			err = context.Canceled
		}
		cancel(err)
	})

	detachDeadline := context.AfterFunc(c.writeDeadline.Context(), func() {
		err := c.writeDeadline.Err()
		if err == nil {
			err = context.DeadlineExceeded
		}
		cancel(err)
	})

	return closeCtx, func() {
		detachLifetime()
		detachDeadline()
		cancel(context.Canceled)
	}
}

func (c *Conn) contextWithCloseAndWriteDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	operationCtx, cancel := context.WithCancelCause(context.Background())

	detachLifetime := context.AfterFunc(c.closed, func() {
		err := c.closed.Err()
		if err == nil {
			err = context.Canceled
		}
		cancel(err)
	})

	detachDeadline := context.AfterFunc(c.writeDeadline.Context(), func() {
		err := c.writeDeadline.Err()
		if err == nil {
			err = context.DeadlineExceeded
		}
		cancel(err)
	})

	detachCtx := context.AfterFunc(ctx, func() {
		err := ctx.Err()
		if err == nil {
			err = context.Canceled
		}
		cancel(err)
	})

	return operationCtx, func() {
		detachLifetime()
		detachDeadline()
		detachCtx()
		cancel(context.Canceled)
	}
}

func (c *Conn) compactPreparedRecords(records []preparedRecord) []preparedDatagram {
	if len(records) == 0 {
		return []preparedDatagram{}
	}

	totalSize := 0
	for _, record := range records {
		totalSize += len(record.raw)
	}

	datagrams := make([]preparedDatagram, len(records))
	flatRaw := make([]byte, 0, totalSize)

	datagramIndex := 0
	currentSize := 0
	offset := 0

	for _, record := range records {
		recordSize := len(record.raw)

		flatRaw = append(flatRaw, record.raw...)

		if currentSize > 0 && currentSize+recordSize >= c.maximumTransmissionUnit {
			end := offset + currentSize
			datagrams[datagramIndex].raw = flatRaw[offset:end:end]
			datagramIndex++
			offset += currentSize
			currentSize = 0
		}

		currentSize += recordSize

		if record.tracked != nil {
			datagrams[datagramIndex].tracked = append(
				datagrams[datagramIndex].tracked,
				*record.tracked,
			)
		}
	}

	end := offset + currentSize
	datagrams[datagramIndex].raw = flatRaw[offset:end:end]

	return datagrams[:datagramIndex+1]
}

func (c *Conn) prepareRecord(outbound *dtlsflight.Outbound) ([]byte, error) {
	if outbound == nil || outbound.Content == nil || !validProtection(outbound.Protection) {
		return nil, dtlserrors.ErrInvalidPacket
	}
	contentType, plaintext, err := marshalRecordContent(outbound.Content)
	if err != nil {
		return nil, err
	}

	epoch := outbound.Epoch
	seq, err := c.allocateLocalSequenceNumber(epoch)
	if err != nil {
		return nil, err
	}

	return c.encodeRecord(epoch, seq, contentType, plaintext, outbound.Protection, nil)
}

func (c *Conn) allocateLocalSequenceNumber(epoch uint64) (uint64, error) {
	if c.exporting.Load() {
		return 0, ErrConnClosed
	}
	common := dtlsstate.CommonState(c.state)
	if state, ok := c.state.(*dtlsstate.State13); ok && state.TrafficKeys != nil {
		common.RetainTrafficCounters(state.TrafficKeys)
	}
	if common.LocalVersion != protocol.Version1_3 && epoch > 0xffff {
		return 0, dtlserrors.ErrEpochOverflow
	}

	return common.AllocateLocalSequenceNumber(epoch, recordlayer.MaxSequenceNumber)
}

func marshalRecordContent(content protocol.Content) (protocol.ContentType, []byte, error) {
	switch content.(type) {
	case *handshake.Handshake, *alert.Alert, *protocol.ApplicationData, *protocol.ACK,
		*protocol.ChangeCipherSpec,
		*protocol.ReturnRoutabilityCheck:
	default:
		return 0, nil, dtlserrors.ErrInvalidContentType
	}

	plaintext, err := content.Marshal()
	if err != nil {
		return 0, nil, err
	}
	if len(plaintext) > maxPlaintextRecordLen {
		return 0, nil, dtlserrors.ErrInvalidPacketLength
	}

	return content.ContentType(), plaintext, nil
}

func validProtection(protection dtlsflight.Protection) bool {
	return protection == dtlsflight.ProtectionPlaintext || protection == dtlsflight.ProtectionCiphertext
}

func (c *Conn) encodeRecord(
	epoch uint64,
	seq uint64,
	contentType protocol.ContentType,
	plaintext []byte,
	protection dtlsflight.Protection,
	padding *uint,
) ([]byte, error) {
	if !validProtection(protection) {
		return nil, dtlserrors.ErrInvalidPacket
	}
	if len(plaintext) > maxPlaintextRecordLen {
		return nil, dtlserrors.ErrInvalidPacketLength
	}
	common := dtlsstate.CommonState(c.state)
	if protection == dtlsflight.ProtectionCiphertext && common.LocalVersion == protocol.Version1_3 {
		return c.sealRecordContentWithPadding(epoch, seq, contentType, plaintext, c.recordPadding(uint(len(plaintext)), padding))
	}

	if epoch > 0xffff {
		return nil, dtlserrors.ErrEpochOverflow
	}
	header := recordlayer.RecordConfig{
		Version:        protocol.Version1_2,
		ContentType:    contentType,
		Epoch:          uint16(epoch), //nolint:gosec // Checked before fixed-header encoding.
		SequenceNumber: seq,
	}
	payload := plaintext
	if c.shouldWrapLegacyCID(protection) {
		var err error
		payload, err = c.marshalLegacyCIDPlaintext(plaintext, contentType, c.recordPadding(uint(len(plaintext)), padding))
		if err != nil {
			return nil, err
		}
		header.ContentType = protocol.ContentTypeConnectionID
		header.ConnectionID = bytes.Clone(common.RemoteConnectionID)
	}
	if protection != dtlsflight.ProtectionCiphertext {
		return recordlayer.MarshalRecord(header, payload)
	}

	return c.sealLegacyRecord(header, payload)
}

func (c *Conn) shouldWrapLegacyCID(protection dtlsflight.Protection) bool {
	return protection == dtlsflight.ProtectionCiphertext && dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_2 && c.state.ShouldWrapConnectionID()
}

func (c *Conn) sealLegacyRecord(header recordlayer.RecordConfig, payload []byte) ([]byte, error) {
	common := dtlsstate.CommonState(c.state)
	if common.CipherSuite == nil {
		return nil, dtlserrors.ErrCipherSuiteNotInit
	}
	state12, ok := c.state.(*dtlsstate.State12)
	if !ok || state12.Protection == nil {
		return nil, dtlserrors.ErrCipherSuiteNotInit
	}
	metadata, err := dtlsciphersuite.NewLegacyRecord(header.ContentType, header.Version, header.Epoch, header.SequenceNumber, header.ConnectionID)
	if err != nil {
		return nil, err
	}
	expectedLen, err := common.CipherSuite.Capabilities().ProtectedLen(len(payload))
	if err != nil {
		return nil, err
	}
	protected, err := state12.Seal(metadata, payload)
	if err != nil {
		return nil, err
	}
	if len(protected) != expectedLen {
		return nil, cryptosuite.ErrInvalidCapabilities
	}

	return recordlayer.MarshalRecord(header, protected)
}

func (c *Conn) marshalLegacyCIDPlaintext(plaintext []byte, contentType protocol.ContentType, paddingLen uint) ([]byte, error) {
	if len(plaintext)+1 > maxCIDInnerPlaintextLen {
		return nil, dtlserrors.ErrInvalidPacketLength
	}
	if paddingLen > uint(maxCIDInnerPlaintextLen-len(plaintext)-1) { //nolint:gosec // Non-negative and bounded.
		return nil, dtlserrors.ErrInvalidPacketLength
	}
	payload, err := recordlayer.MarshalInnerPlaintext(plaintext, contentType, int(paddingLen)) //nolint:gosec // Bounded by maxCIDInnerPlaintextLen above.
	if err != nil {
		return nil, err
	}
	if len(payload) > maxCIDInnerPlaintextLen {
		return nil, dtlserrors.ErrInvalidPacketLength
	}

	return payload, nil
}

func (c *Conn) sealRecordContent(
	epoch uint64,
	seq uint64,
	contentType protocol.ContentType,
	plaintext []byte,
) ([]byte, error) {
	return c.sealRecordContentWithPadding(epoch, seq, contentType, plaintext, c.recordPadding(uint(len(plaintext)), nil))
}

func (c *Conn) sealRecordContentWithPadding(epoch, seq uint64, contentType protocol.ContentType, plaintext []byte, paddingLen uint) ([]byte, error) {
	if epoch == dtlsflight13.EpochEarlyData &&
		(!dtlsstate.CommonState(c.state).IsClient || contentType != protocol.ContentTypeApplicationData) {
		return nil, dtlserrors.ErrInvalidContentType
	}
	generation, err := c.writeTrafficGeneration(epoch)
	if err != nil {
		return nil, err
	}

	innerPlaintext, padding, err := marshalUnifiedInnerPlaintext(plaintext, contentType, paddingLen)
	if err != nil {
		return nil, err
	}
	header := c.unifiedRecordHeader(epoch, seq)

	capabilities, err := generation.Capabilities(dtlsstate.CommonState(c.state).CipherSuite)
	if err != nil {
		return nil, err
	}
	if !capabilities.SupportsVersion(protocol.Version1_3) {
		return nil, cryptosuite.ErrInvalidCapabilities
	}
	innerPlaintext, protectedLen, sampleLen, err := padUnifiedPlaintext(capabilities, innerPlaintext, plaintext, contentType, padding)
	if err != nil {
		return nil, err
	}

	return sealUnifiedRecord(epoch, seq, header, generation, innerPlaintext, protectedLen, sampleLen)
}

func (c *Conn) unifiedRecordHeader(epoch, seq uint64) recordlayer.CiphertextConfig {
	header := recordlayer.CiphertextConfig{EpochLow: uint8(epoch & 0x3), SequenceNumber: uint16(seq & 0xffff), TwoByteSequence: true, LengthPresent: true}
	if state13, ok := c.state.(*dtlsstate.State13); ok &&
		state13.CID.Negotiated && state13.CID.Send.UseCID {
		header.ConnectionID = bytes.Clone(state13.CID.Send.Active)
	}

	return header
}

func sealUnifiedRecord(epoch, seq uint64, header recordlayer.CiphertextConfig, generation *dtlsstate.TrafficGeneration, innerPlaintext []byte, protectedLen, sampleLen int) ([]byte, error) {
	var headerBuffer [260]byte
	clearHeader, err := recordwire.AppendUnifiedHeader(headerBuffer[:0], header.EpochLow, header.SequenceNumber, header.TwoByteSequence, header.ConnectionID, header.LengthPresent, protectedLen)
	if err != nil {
		return nil, err
	}
	metadata, err := dtlsciphersuite.NewUnifiedRecord(epoch, seq, clearHeader, protectedLen)
	if err != nil {
		return nil, err
	}
	protected, err := generation.Seal(metadata, innerPlaintext)
	if err != nil {
		return nil, err
	}
	if len(protected) != protectedLen {
		return nil, cryptosuite.ErrInvalidCapabilities
	}
	if len(protected) < sampleLen {
		return nil, dtlserrors.ErrBufferTooSmall
	}
	mask, err := generation.Protection.Mask(protected[:sampleLen])
	if err != nil {
		return nil, err
	}
	header.SequenceNumber, err = applySequenceNumberMask(
		header.SequenceNumber,
		true,
		mask,
	)
	if err != nil {
		return nil, err
	}

	return recordlayer.MarshalCiphertext(header, protected)
}

func (c *Conn) recordPadding(plaintextLen uint, padding *uint) uint {
	if padding != nil {
		return *padding
	}
	if c.paddingLengthGenerator != nil {
		return c.paddingLengthGenerator(plaintextLen)
	}

	return 0
}

func marshalUnifiedInnerPlaintext(plaintext []byte, contentType protocol.ContentType, paddingLen uint) ([]byte, int, error) {
	if paddingLen > maxDTLS13InnerPlaintextLen {
		return nil, 0, dtlserrors.ErrInvalidPacketLength
	}
	padding := int(paddingLen)
	if len(plaintext) >= maxDTLS13InnerPlaintextLen-padding {
		return nil, 0, dtlserrors.ErrInvalidPacketLength
	}
	innerPlaintext, err := recordlayer.MarshalInnerPlaintext(plaintext, contentType, padding)
	if err != nil {
		return nil, 0, err
	}

	return innerPlaintext, padding, nil
}

func padUnifiedPlaintext(capabilities cryptosuite.Capabilities, innerPlaintext, plaintext []byte, contentType protocol.ContentType, padding int) ([]byte, int, int, error) {
	protectedLen, err := capabilities.ProtectedLen(len(innerPlaintext))
	if err != nil {
		return nil, 0, 0, err
	}
	// Record-number encryption requires at least 16 bytes of ciphertext, so
	// senders MUST pad short plaintexts to produce a suitable-length ciphertext.
	//
	// https://www.rfc-editor.org/rfc/rfc9147#section-4.2.3
	sampleLen := capabilities.MaskLen()
	if sampleLen <= 0 {
		return nil, 0, 0, cryptosuite.ErrInvalidCapabilities
	}
	if protectedLen < sampleLen {
		innerPlaintext, err = recordlayer.MarshalInnerPlaintext(plaintext, contentType, padding+sampleLen-protectedLen)
		if err != nil {
			return nil, 0, 0, err
		}
		if len(innerPlaintext) > maxDTLS13InnerPlaintextLen {
			return nil, 0, 0, dtlserrors.ErrInvalidPacketLength
		}
		protectedLen, err = capabilities.ProtectedLen(len(innerPlaintext))
		if err != nil {
			return nil, 0, 0, err
		}
	}

	return innerPlaintext, protectedLen, sampleLen, nil
}

func applySequenceNumberMask(
	sequenceNumber uint16,
	twoBytes bool,
	mask []byte,
) (uint16, error) {
	if !twoBytes {
		if len(mask) < 1 {
			return 0, dtlserrors.ErrBufferTooSmall
		}

		return (sequenceNumber ^ uint16(mask[0])) & 0xff, nil
	}
	if len(mask) < 2 {
		return 0, dtlserrors.ErrBufferTooSmall
	}

	return sequenceNumber ^ uint16(mask[0])<<8 ^ uint16(mask[1]), nil
}

func (c *Conn) writeTrafficGeneration(epoch uint64) (*dtlsstate.TrafficGeneration, error) {
	state13, ok := c.state.(*dtlsstate.State13)
	if !ok {
		return nil, dtlserrors.ErrInvalidInternalState
	}
	if state13.TrafficKeys == nil {
		return nil, dtlserrors.ErrCipherSuiteNotInit
	}
	generation, ok := state13.TrafficKeys.Write(epoch)
	if !ok || generation.Protection == nil {
		return nil, dtlserrors.ErrCipherSuiteNotInit
	}

	return generation, nil
}

type preparedRecord struct {
	raw     []byte
	tracked *dtlshandshake.SentHandshakeRecord
}

func (c *Conn) prepareHandshakeRecords(outbound *dtlsflight.Outbound, dtlsHandshake *handshake.Handshake) ([]preparedRecord, error) {
	raw, err := dtlsHandshake.Marshal()
	if err != nil {
		return nil, err
	}
	if outbound.HandshakeFragments == nil {
		if outbound.HandshakeFragments, err = c.fragmentHandshake(outbound, dtlsHandshake.Header, raw); err != nil {
			return nil, err
		}
	}
	fragments, err := c.pendingHandshakeFragments(outbound)
	if err != nil {
		return nil, err
	}
	rawPackets := make([]preparedRecord, 0, len(fragments))
	epoch := outbound.Epoch
	for _, fragment := range fragments {
		handshakeFragment, err := marshalHandshakeFragment(fragment.Header, raw)
		if err != nil {
			return nil, err
		}
		seq, err := c.allocateLocalSequenceNumber(epoch)
		if err != nil {
			return nil, err
		}
		rawPacket, err := c.encodeRecord(epoch, seq, protocol.ContentTypeHandshake, handshakeFragment, outbound.Protection, &fragment.Padding)
		if err != nil {
			return nil, err
		}
		prepared := preparedRecord{raw: rawPacket}
		if outbound.TrackACK {
			fragmentHeader := fragment.Header
			prepared.tracked = &dtlshandshake.SentHandshakeRecord{
				Number:    protocol.RecordNumber{Epoch: epoch, SequenceNumber: seq},
				Fragments: []dtlshandshake.SentHandshakeFragment{{MessageSequence: fragmentHeader.MessageSequence, Offset: fragmentHeader.FragmentOffset, Length: fragmentHeader.FragmentLength}},
			}
		}
		rawPackets = append(rawPackets, prepared)
	}

	return rawPackets, nil
}

func selectHandshakeFragments(offsets map[uint32]uint32, header handshake.Header) []handshake.Header {
	if offsets == nil {
		return []handshake.Header{header}
	}
	var selected []handshake.Header
	for offset, length := range offsets {
		start, end := max(offset, header.FragmentOffset), min(offset+length, header.FragmentOffset+header.FragmentLength)
		if start < end || (length == 0 && header.FragmentLength == 0 && offset == header.FragmentOffset) {
			fragment := header
			fragment.FragmentOffset, fragment.FragmentLength = start, end-start
			selected = append(selected, fragment)
		}
	}
	slices.SortFunc(selected, func(a, b handshake.Header) int { return cmp.Compare(a.FragmentOffset, b.FragmentOffset) })

	return selected
}

func (c *Conn) pendingHandshakeFragments(outbound *dtlsflight.Outbound) ([]dtlsflight.HandshakeFragment, error) {
	layout, err := c.handshakeRecordLayout(outbound)
	if err != nil {
		return nil, err
	}
	var fragments []dtlsflight.HandshakeFragment
	for _, fragment := range outbound.HandshakeFragments {
		for _, header := range selectHandshakeFragments(outbound.HandshakeFragmentOffsets, fragment.Header) {
			remaining := header.FragmentLength
			for {
				length, _, err := c.fitHandshakeFragment(layout, int(remaining), &fragment.Padding)
				if err != nil {
					return nil, err
				}
				header.FragmentLength = length
				fragments = append(fragments, dtlsflight.HandshakeFragment{Header: header, Padding: fragment.Padding})
				remaining -= length
				if remaining == 0 {
					break
				}
				header.FragmentOffset += length
			}
		}
	}

	return fragments, nil
}

func (c *Conn) fragmentHandshake(outbound *dtlsflight.Outbound, header handshake.Header, raw []byte) ([]dtlsflight.HandshakeFragment, error) {
	layout, err := c.handshakeRecordLayout(outbound)
	if err != nil {
		return nil, err
	}
	limit := min(layout.mtu-layout.headerLen-handshake.HeaderLength, maxPlaintextRecordLen-handshake.HeaderLength)
	content := raw[handshake.HeaderLength:]
	if limit < 0 || (limit == 0 && len(content) != 0) {
		return nil, dtlserrors.ErrInvalidPacketLength
	}
	var fragments []dtlsflight.HandshakeFragment
	for {
		length, padding, err := c.fitHandshakeFragment(layout, min(len(content), limit), nil)
		if err != nil {
			return nil, err
		}
		header.FragmentLength = length
		fragments = append(fragments, dtlsflight.HandshakeFragment{Header: header, Padding: padding})
		content = content[header.FragmentLength:]
		if len(content) == 0 {
			return fragments, nil
		}
		header.FragmentOffset += header.FragmentLength
	}
}

func marshalHandshakeFragment(header handshake.Header, message []byte) ([]byte, error) {
	if len(message) < handshake.HeaderLength ||
		uint64(header.FragmentOffset)+uint64(header.FragmentLength) > uint64(len(message))-handshake.HeaderLength {
		return nil, dtlserrors.ErrInvalidPacketLength
	}
	content := message[handshake.HeaderLength+header.FragmentOffset : handshake.HeaderLength+header.FragmentOffset+header.FragmentLength]
	plaintext := make([]byte, handshake.HeaderLength+len(content))
	if _, err := header.MarshalTo(plaintext); err != nil {
		return nil, err
	}
	copy(plaintext[handshake.HeaderLength:], content)

	return plaintext, nil
}

type handshakeRecordLayout struct {
	capabilities          cryptosuite.Capabilities
	mtu, headerLen, limit int
	padded                bool
}

func (c *Conn) handshakeRecordLayout(outbound *dtlsflight.Outbound) (handshakeRecordLayout, error) {
	layout := handshakeRecordLayout{mtu: c.maximumTransmissionUnit, headerLen: recordlayer.FixedHeaderSize}
	if outbound.Protection != dtlsflight.ProtectionCiphertext {
		return layout, nil
	}
	common := dtlsstate.CommonState(c.state)
	layout.limit = maxPlaintextRecordLen
	if common.LocalVersion == protocol.Version1_3 {
		generation, err := c.writeTrafficGeneration(outbound.Epoch)
		if err != nil {
			return layout, err
		}
		layout.capabilities, err = generation.Capabilities(common.CipherSuite)
		if err != nil {
			return layout, err
		}
		if !layout.capabilities.SupportsVersion(protocol.Version1_3) {
			return layout, cryptosuite.ErrInvalidCapabilities
		}
		layout.limit, layout.padded = maxDTLS13InnerPlaintextLen, true
		header := c.unifiedRecordHeader(outbound.Epoch, 0)
		var buffer [260]byte
		raw, err := recordwire.AppendUnifiedHeader(buffer[:0], header.EpochLow, 0, header.TwoByteSequence, header.ConnectionID, header.LengthPresent, 0)
		layout.headerLen = len(raw)

		return layout, err
	}
	if common.CipherSuite == nil {
		return layout, dtlserrors.ErrCipherSuiteNotInit
	}
	layout.capabilities = common.CipherSuite.Capabilities()
	if c.shouldWrapLegacyCID(outbound.Protection) {
		layout.headerLen += len(common.RemoteConnectionID)
		layout.padded = true
	}

	return layout, nil
}

func (l handshakeRecordLayout) remaining(plaintextLen int, padding uint) (int, error) {
	if l.limit == 0 {
		return l.mtu - l.headerLen - plaintextLen, nil
	}
	if l.padded {
		if padding > maxDTLS13InnerPlaintextLen {
			return -maxDTLS13InnerPlaintextLen, nil
		}
		plaintextLen += 1 + int(padding)
	}
	if plaintextLen > l.limit {
		return l.limit - plaintextLen, nil
	}
	protectedLen, err := l.capabilities.ProtectedLen(plaintextLen)
	if err != nil {
		return 0, err
	}
	extra := max(0, l.capabilities.MaskLen()-protectedLen)

	return min(l.limit-plaintextLen-extra, l.mtu-l.headerLen-protectedLen-extra), nil
}

func (c *Conn) fitHandshakeFragment(layout handshakeRecordLayout, length int, fixedPadding *uint) (uint32, uint, error) {
	initial, fast := length, true
	for minimum := min(1, initial); length >= minimum; {
		if length < 0 || length > maxPlaintextRecordLen {
			return 0, 0, dtlserrors.ErrInvalidPacketLength
		}
		var padding uint
		if layout.padded {
			padding = c.recordPadding(handshake.HeaderLength+uint(length), fixedPadding)
		}
		remaining, err := layout.remaining(handshake.HeaderLength+length, padding)
		if err != nil {
			return 0, 0, err
		}
		if remaining >= 0 {
			return uint32(length), padding, nil
		}
		switch {
		case !fast:
			length--

			continue
		case length > 1:
			length = max(1, length+remaining)

			continue
		}
		length, err = c.handshakeFragmentSearchBound(layout, initial, fixedPadding)
		if err != nil {
			return 0, 0, err
		}
		minimum, fast = 1, false
	}

	return 0, 0, dtlserrors.ErrInvalidPacketLength
}

func (c *Conn) handshakeFragmentSearchBound(layout handshakeRecordLayout, length int, fixedPadding *uint) (int, error) {
	if fixedPadding != nil || !layout.padded || c.paddingLengthGenerator == nil {
		return 0, dtlserrors.ErrInvalidPacketLength
	}
	low, high := 1, length-1
	for low <= high {
		middle := low + (high-low)/2
		remaining, err := layout.remaining(handshake.HeaderLength+middle, 0)
		if err != nil {
			return 0, err
		}
		if remaining >= 0 {
			low = middle + 1
		} else {
			high = middle - 1
		}
	}
	if high < 1 {
		return 0, dtlserrors.ErrInvalidPacketLength
	}

	return high, nil
}

// readBufferPools caches read buffer pools by size so buffers are reused across
// connections. Only a small bounded set of distinct sizes is expected in a
// program.
var readBufferPools sync.Map //nolint:gochecknoglobals // map[int]*sync.Pool

// readBufferPoolForSize returns the shared read buffer pool for size.
func readBufferPoolForSize(size int) *sync.Pool {
	pool, _ := readBufferPools.LoadOrStore(size, &sync.Pool{
		New: func() any {
			b := make([]byte, size)

			return &b
		},
	})

	return pool.(*sync.Pool) //nolint:forcetypeassert // only *sync.Pool values are stored
}

func (c *Conn) readAndBuffer(ctx context.Context) error {
	summary, err := c.readAndProcessDatagram(ctx)
	if err != nil {
		return err
	}
	handedOff := summary.containsHandshake || len(summary.receivedACKs) > 0
	if handedOff {
		c.handOffHandshake(summary)
	}
	replayed, err := c.replayReadyPackets(ctx)
	if err != nil {
		return err
	}
	if !handedOff && !replayed {
		c.signalHandshakeQuiescent()
	}

	return nil
}

// readAfterStart reads the next datagram once the FSM lets the reader start.
func (c *Conn) readAfterStart(ctx context.Context) error {
	if starter, ok := c.fsm.(dtlshandshake.ReaderStarter); ok {
		select {
		case <-starter.ReaderStart():
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	return c.readAndBuffer(ctx)
}

// handOffHandshake passes received handshake records and ACKs to the FSM and
// waits until it lets the reader go on.
func (c *Conn) handOffHandshake(summary datagramProcessingSummary) {
	received := dtlshandshake.RecvHandshakeState{
		Done:                    make(chan struct{}),
		HasHandshake:            summary.containsHandshake,
		IsRetransmit:            summary.retransmit,
		IsRetransmitStart:       summary.retransmitStart,
		IsClientHelloRetransmit: summary.clientHelloRetransmit,
		ACKs:                    summary.receivedACKs,
		RecordsToACK:            c.takePendingACKs(),
	}
	select {
	case c.handshakeRecv <- received:
		// If the other party may retransmit the flight,
		// we should respond even if it not a new message.
		<-received.Done
	case <-c.fsm.Done():
	}
}

// replayReadyPackets replays queued DTLS 1.2 records after ChangeCipherSpec.
// Verify Finished first so data and alerts cannot displace it from the replay
// window or close the connection before verification.
func (c *Conn) replayReadyPackets(ctx context.Context) (bool, error) {
	if !c.replayPending.Load() {
		return false, nil
	}
	var handedOff bool
	if !c.isHandshakeCompletedSuccessfully() {
		var err error
		if handedOff, err = c.replayAndHandOff(ctx, true); err != nil || !c.isHandshakeCompletedSuccessfully() {
			return handedOff, err
		}
	}
	c.replayPending.Store(false)
	replayed, err := c.replayAndHandOff(ctx, false)

	return handedOff || replayed, err
}

// replayAndHandOff replays queued records and passes any handshake records
// among them to the FSM.
func (c *Conn) replayAndHandOff(ctx context.Context, handshakeOnly bool) (bool, error) {
	summary, err := c.replayQueuedPackets(ctx, handshakeOnly)
	var warning *alertError
	if summary.containsHandshake && (err == nil || errors.As(err, &warning) && !warning.IsFatalOrCloseNotify()) {
		c.handOffHandshake(summary)

		return true, err
	}

	return false, err
}

func (c *Conn) readAndProcessDatagram(ctx context.Context) (datagramProcessingSummary, error) {
	bufptr, ok := c.readBufferPool.Get().(*[]byte)
	if !ok {
		return datagramProcessingSummary{}, dtlserrors.ErrFailedToAccessPoolReadBuffer
	}
	bufferLease := readBufferLease{conn: c, pool: c.readBufferPool, recyclableReadBuffer: bufptr}
	defer bufferLease.releaseReadBuffer()

	b := *bufptr
	var i int
	var rAddr net.Addr
	var err error
	if c.detached != nil {
		i, rAddr, err = c.detached.readDatagram(ctx, b)
	} else {
		i, rAddr, err = c.readDatagram(ctx, b)
	}
	if idtlsnet.IsShortBuffer(err) {
		c.log.Debugf("receive buffer too small (%d bytes); received %d bytes from %v: %v", len(b), i, rAddr, err)
		// windows UDP reads can return a truncated prefix without its sender address.
		if i == 0 || rAddr == nil {
			return datagramProcessingSummary{}, nil
		}
	} else if err != nil {
		return datagramProcessingSummary{}, netError(err)
	}

	return c.processDatagram(ctx, b[:i], rAddr, &bufferLease)
}

func (c *Conn) processDatagram(ctx context.Context, datagram []byte, rAddr net.Addr, bufferLease *readBufferLease) (datagramProcessingSummary, error) {
	pkts, err := c.unpackDatagram(datagram)
	if len(pkts) == 0 {
		// Framing errors are unauthenticated input, not connection failures.
		if err != nil {
			c.log.Debugf("discarded datagram: %v", err)
		}

		return datagramProcessingSummary{}, nil
	}

	if err != nil {
		c.log.Debugf("discarded malformed datagram suffix: %v", err)
	}

	return c.processDatagramPackets(ctx, pkts, rAddr, bufferLease)
}

func (c *Conn) processDatagramPackets(ctx context.Context, pkts [][]byte, rAddr net.Addr, bufferLease *readBufferLease) (datagramProcessingSummary, error) {
	datagramContainsCID := recordsContainCID(pkts)
	bufferLease.pendingCID = c.pendingCIDNegotiation()
	if bufferLease.pendingCID {
		datagramContainsCID = recordsContainDTLS13CID(pkts)
	}
	bufferLease.datagramContainsCID = datagramContainsCID

	var summary datagramProcessingSummary
	for _, p := range pkts {
		outcome, err := c.processIncomingPacket(ctx, p, rAddr, bufferLease, datagramContainsCID)
		if err != nil {
			return datagramProcessingSummary{}, err
		}
		summary.containsHandshake = summary.containsHandshake || outcome.containsHandshake
		summary.retransmit = summary.retransmit || outcome.retransmit
		summary.retransmitStart = summary.retransmitStart || outcome.retransmitStart
		summary.clientHelloRetransmit = summary.clientHelloRetransmit || outcome.clientHelloRetransmit
		if outcome.receivedACK != nil {
			summary.receivedACKs = append(summary.receivedACKs, *outcome.receivedACK)
		}
	}

	return summary, nil
}

func (c *Conn) handleQueuedPackets(ctx context.Context) error {
	_, err := c.replayQueuedPackets(ctx, false)

	return err
}

// replayQueuedPackets replays records selected by handshakeOnly.
// Warnings are deferred; fatal alerts and close_notify stop replay.
func (c *Conn) replayQueuedPackets(ctx context.Context, handshakeOnly bool) (datagramProcessingSummary, error) {
	if c.pendingCIDNegotiation() {
		return datagramProcessingSummary{}, nil
	}

	var summary datagramProcessingSummary
	var warning error
	for _, p := range c.takeQueuedPackets(handshakeOnly) {
		outcome, err := c.replayQueuedPacket(ctx, p)
		summary.containsHandshake = summary.containsHandshake || outcome.containsHandshake
		summary.retransmit = summary.retransmit || outcome.retransmit
		summary.retransmitStart = summary.retransmitStart || outcome.retransmitStart
		var e *alertError
		if errors.As(err, &e) && !e.IsFatalOrCloseNotify() {
			if warning == nil {
				warning = e
			}

			continue
		}
		if err != nil {
			return summary, err
		}
	}

	return summary, warning
}

func (c *Conn) replayQueuedPacket(ctx context.Context, p addrPkt) (packetOutcome, error) {
	if p.pendingCID && c.inboundCIDRequired() && !p.datagramContainsCID {
		return packetOutcome{}, nil
	}

	return c.processIncomingPacket(ctx, p.data, p.rAddr, nil, p.datagramContainsCID) // don't re-enqueue
}

// takeQueuedPackets removes records selected by handshakeOnly for replay.
// DTLS 1.2 records are sorted by epoch and sequence number.
func (c *Conn) takeQueuedPackets(handshakeOnly bool) []addrPkt {
	c.lock.Lock()
	pkts := c.encryptedPackets
	c.encryptedPackets = nil
	if handshakeOnly {
		pkts, c.encryptedPackets = splitHandshakeRecords(pkts)
	}
	c.lock.Unlock()

	if dtlsstate.CommonState(c.state).LocalVersion != protocol.Version1_3 {
		// Epoch and sequence number sit at the same offsets in every DTLS 1.2
		// record header, connection ID records included. Records queued before
		// version selection may be shorter DTLS 1.3 records; they sort first.
		key := func(p addrPkt) []byte {
			if len(p.data) < 11 {
				return nil
			}

			return p.data[3:11]
		}
		slices.SortStableFunc(pkts, func(a, b addrPkt) int {
			return bytes.Compare(key(a), key(b))
		})
	}

	return pkts
}

// splitHandshakeRecords selects DTLS 1.2 handshake records.
// CID records hide their type, so a CID-wrapped Finished must be retransmitted.
func splitHandshakeRecords(pkts []addrPkt) (handshakes, rest []addrPkt) {
	for _, p := range pkts {
		if protocol.ContentType(p.data[0]) == protocol.ContentTypeHandshake {
			handshakes = append(handshakes, p)
		} else {
			rest = append(rest, p)
		}
	}

	return handshakes, rest
}

func (c *Conn) enqueueEncryptedPackets(packet addrPkt) bool {
	c.lock.Lock()
	defer c.lock.Unlock()

	if len(c.encryptedPackets) >= maxAppDataPacketQueueSize {
		return false
	}

	// scanned records borrow the read datagram
	packet.data = bytes.Clone(packet.data)
	packet.data = packet.data[:len(packet.data):len(packet.data)]
	c.encryptedPackets = append(c.encryptedPackets, packet)

	return true
}

func (c *Conn) maxQueueableFutureEpoch(remoteEpoch uint64) uint64 {
	if remoteEpoch == ^uint64(0) {
		return remoteEpoch
	}
	maxEpoch := remoteEpoch + 1
	if remoteEpoch >= dtlsflight13.EpochHandshake {
		return maxEpoch
	}
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
		return dtlsflight13.EpochHandshake
	}
	if dtlsstate.CommonState(c.state).LocalVersion != 0 {
		return maxEpoch
	}
	if c.handshakeConfig != nil && c.handshakeConfig.MaxVersion == protocol.Version1_3 {
		return dtlsflight13.EpochHandshake
	}

	return maxEpoch
}

func (c *Conn) unpackDatagram(buf []byte) ([][]byte, error) {
	if len(buf) == 0 {
		return nil, nil
	}

	common := dtlsstate.CommonState(c.state)
	localCID := common.LocalConnectionIDForInboundRecords()
	cidLength := len(localCID)
	if state, ok := c.state.(*dtlsstate.State13); ok && state.CID.Negotiated {
		cidLength = state.CID.Receive.Length
	}
	config := recordlayer.UnpackDatagramConfig{TargetVersion: common.LocalVersion, CIDLength: cidLength, CIDRequired: c.inboundCIDRequired()}
	records, err := recordlayer.UnpackDatagram(buf, config)
	if cidLength == 0 {
		return records, err
	}

	for i, record := range records {
		cid := recordConnectionID(record, cidLength)
		if len(cid) == 0 {
			continue
		}
		if !c.acceptsInboundCID(cid) {
			// Without a matching CID, protected siblings cannot inherit this
			// association from an unrecognized later record.
			if config.CIDRequired && !recordsContainCID(records[:i]) {
				return nil, dtlserrors.ErrInvalidCiphertextHeader
			}

			return records[:i], nil
		}
	}

	return records, err
}

func (c *Conn) inboundCIDRequired() bool {
	common := dtlsstate.CommonState(c.state)
	if common.LocalVersion == protocol.Version1_3 {
		state13, ok := c.state.(*dtlsstate.State13)
		// because early records precede CID negotiation. but per-record CID validation still
		// applies to handshake and application epochs in unmarshalCiphertextRecord.
		if ok && state13.EarlyDataStatus == dtlsstate.EarlyDataAccepted && !c.isHandshakeCompletedSuccessfully() {
			return false
		}

		return ok && state13.CID.Negotiated && state13.CID.Receive.Expected
	}
	if common.LocalVersion == protocol.Version1_2 {
		return len(common.LocalConnectionID()) > 0
	}

	return false
}

func recordsContainDTLS13CID(records [][]byte) bool {
	for _, record := range records {
		if protocol.IsDTLS13Ciphertext(protocol.ContentType(record[0])) && record[0]&recordwire.CIDBit != 0 {
			return true
		}
	}

	return false
}

func recordsContainCID(records [][]byte) bool {
	for _, record := range records {
		contentType := protocol.ContentType(record[0])
		if contentType == protocol.ContentTypeConnectionID || protocol.IsDTLS13Ciphertext(contentType) && record[0]&recordwire.CIDBit != 0 {
			return true
		}
	}

	return false
}

func (c *Conn) queueableCiphertextEpoch(epochLow uint8, remoteEpoch uint64) bool {
	maximum := c.maxQueueableFutureEpoch(remoteEpoch)
	for epoch := remoteEpoch; epoch < maximum; {
		epoch++
		if uint8(epoch&recordwire.EpochMask) == epochLow {
			return true
		}
	}

	return false
}

func (c *Conn) unmarshalCiphertextRecord(
	buf []byte,
	datagramContainsCID bool,
) (recordlayer.ParsedRecord, error) {
	record := recordlayer.ParsedRecord{}
	hasCID := buf[0]&recordwire.CIDBit != 0
	localCID := dtlsstate.CommonState(c.state).LocalConnectionIDForInboundRecords()
	cidExpected, cidAllowed, err := c.ciphertextCIDPolicy(localCID)
	if err != nil {
		return record, err
	}
	if hasCID && !cidAllowed {
		return record, dtlserrors.ErrInvalidCiphertextHeader
	}
	record, err = recordlayer.ParseRecord(buf, len(localCID))
	if err != nil {
		return record, err
	}
	if cidExpected && !hasCID {
		if !c.allowsMissingCiphertextCID(record, datagramContainsCID) {
			return record, dtlserrors.ErrInvalidCiphertextHeader
		}
	}
	if hasCID && !c.acceptsInboundCID(record.ConnectionID()) {
		return record, dtlserrors.ErrInvalidCiphertextHeader
	}

	return record, nil
}

func (c *Conn) allowsMissingCiphertextCID(record recordlayer.ParsedRecord, datagramContainsCID bool) bool {
	return datagramContainsCID || record.EpochLow() == uint8(dtlsflight13.EpochEarlyData) &&
		dtlsstate.CommonState(c.state).RemoteEpoch() <= dtlsflight13.EpochApplication
}

func (c *Conn) ciphertextCIDPolicy(localCID []byte) (expected, allowed bool, err error) {
	state13, ok := c.state.(*dtlsstate.State13)
	if !ok || !state13.CID.Negotiated {
		return false, len(localCID) > 0, nil
	}
	if state13.CID.Receive.Length != len(localCID) {
		return false, false, dtlserrors.ErrInvalidCiphertextHeader
	}

	return state13.CID.Receive.Expected, state13.CID.Receive.Expected, nil
}

type openedRecord struct {
	Content  []byte
	RealType protocol.ContentType
}

func (c *Conn) openCiphertextRecord(record recordlayer.ParsedRecord) (openedRecord, uint64, uint64, error) {
	state13, ok := c.state.(*dtlsstate.State13)
	if !ok {
		return openedRecord{}, 0, 0, dtlserrors.ErrInvalidInternalState
	}
	if state13.TrafficKeys == nil {
		return openedRecord{}, 0, 0, dtlserrors.ErrCipherSuiteNotInit
	}
	generation, ok := state13.TrafficKeys.ReadCandidate(record.EpochLow(), max(state13.RemoteEpoch(), dtlsflight13.EpochEarlyData))
	if !ok {
		return openedRecord{}, 0, 0, dtlserrors.ErrInvalidEpoch
	}
	if generation.Protection == nil {
		return openedRecord{}, 0, 0, operationalProtectionError(dtlserrors.ErrCipherSuiteNotInit)
	}
	plaintext, sequence, err := c.openCiphertextWithGeneration(record, generation)
	if err != nil {
		return openedRecord{}, 0, 0, err
	}

	return plaintext, sequence, generation.Epoch, nil
}

func (c *Conn) openCiphertextWithGeneration(
	record recordlayer.ParsedRecord,
	generation *dtlsstate.TrafficGeneration,
) (openedRecord, uint64, error) {
	common := dtlsstate.CommonState(c.state)
	capabilities, err := generation.Capabilities(common.CipherSuite)
	if err != nil {
		return openedRecord{}, 0, operationalProtectionError(err)
	}
	_, err = capabilities.PlaintextLenUpperBound(len(record.Payload()))
	if err != nil {
		return openedRecord{}, 0, errRecordAuthentication
	}
	sampleLen := capabilities.MaskLen()
	if sampleLen <= 0 || len(record.Payload()) < sampleLen {
		return openedRecord{}, 0, errRecordAuthentication
	}
	mask, err := generation.Protection.Mask(record.Payload()[:sampleLen])
	if err != nil {
		return openedRecord{}, 0, operationalProtectionError(err)
	}
	clearSequence, err := applySequenceNumberMask(uint16(record.SequenceNumber()&0xffff), record.SequenceBytes() == 2, mask)
	if err != nil {
		return openedRecord{}, 0, operationalProtectionError(err)
	}

	return c.openUnmaskedCiphertext(record, generation, capabilities, clearSequence)
}

func (c *Conn) openUnmaskedCiphertext(record recordlayer.ParsedRecord, generation *dtlsstate.TrafficGeneration, capabilities cryptosuite.Capabilities, clearSequence uint16) (openedRecord, uint64, error) {
	common := dtlsstate.CommonState(c.state)
	var headerBuffer [260]byte
	clearHeader := headerBuffer[:len(record.HeaderBytes())]
	copy(clearHeader, record.HeaderBytes())
	sequenceOffset := 1 + len(record.ConnectionID())
	if record.SequenceBytes() == 2 {
		clearHeader[sequenceOffset] = byte(clearSequence >> 8)
		sequenceOffset++
	}
	clearHeader[sequenceOffset] = byte(clearSequence & 0xff)
	highest, _ := common.HighestRemoteSequenceNumber(generation.Epoch)
	sequenceNumber := reconstructSequenceNumber(clearSequence, record.SequenceBytes() == 2, highest)
	metadata, err := dtlsciphersuite.NewUnifiedRecord(generation.Epoch, sequenceNumber, clearHeader, len(record.Payload()))
	if err != nil {
		return openedRecord{}, 0, operationalProtectionError(err)
	}
	plaintext, err := generation.Open(metadata, record.Payload())
	if errors.Is(err, cryptosuite.ErrAuthenticationFailed) {
		return openedRecord{}, 0, errRecordAuthentication
	}
	if err != nil {
		return openedRecord{}, 0, operationalProtectionError(err)
	}
	if len(plaintext) > maxDTLS13InnerPlaintextLen {
		return openedRecord{}, 0, errRecordAuthentication
	}
	if lengthErr := capabilities.ValidatePlaintextLen(len(record.Payload()), len(plaintext)); lengthErr != nil {
		return openedRecord{}, 0, operationalProtectionError(lengthErr)
	}

	common.UpdateRemoteSequenceNumber(generation.Epoch, sequenceNumber)

	return c.parseUnifiedInnerPlaintext(plaintext, generation.Epoch, sequenceNumber)
}

func (c *Conn) parseUnifiedInnerPlaintext(plaintext []byte, epoch, sequenceNumber uint64) (openedRecord, uint64, error) {
	content, realType, _, err := recordlayer.ParseInnerPlaintext(plaintext)
	innerPlaintext := openedRecord{Content: content, RealType: realType}
	if err != nil {
		return openedRecord{}, 0, err
	}
	if len(innerPlaintext.Content) > maxPlaintextRecordLen {
		return openedRecord{}, 0, dtlserrors.ErrInvalidPacketLength
	}
	if epoch == dtlsflight13.EpochEarlyData &&
		(dtlsstate.CommonState(c.state).IsClient || innerPlaintext.RealType != protocol.ContentTypeApplicationData) {
		return openedRecord{}, 0, dtlserrors.ErrInvalidContentType
	}

	switch innerPlaintext.RealType {
	case protocol.ContentTypeAlert,
		protocol.ContentTypeHandshake,
		protocol.ContentTypeApplicationData,
		protocol.ContentTypeACK,
		protocol.ContentTypeReturnRoutabilityCheck:
		return innerPlaintext, sequenceNumber, nil
	default:
		return openedRecord{}, 0, dtlserrors.ErrInvalidContentType
	}
}

func reconstructSequenceNumber(partial uint16, seqBit bool, highest uint64) uint64 {
	bits := uint(8)
	if seqBit {
		bits = 16
	}

	window := uint64(1) << bits
	halfWindow := window / 2
	mask := window - 1
	expected := highest + 1
	candidate := (expected & ^mask) | (uint64(partial) & mask)
	if candidate+halfWindow <= expected {
		return candidate + window
	}
	if candidate > expected+halfWindow && candidate >= window {
		return candidate - window
	}

	return candidate
}

func (c *Conn) prepareIncomingPacket(buf []byte, rAddr net.Addr, bufferLease *readBufferLease, datagramContainsCID bool) (incomingPacketState, bool, error) {
	if protocol.IsDTLS13Ciphertext(protocol.ContentType(buf[0])) {
		version := dtlsstate.CommonState(c.state).LocalVersion
		if version != 0 && version != protocol.Version1_3 {
			c.log.Debug("discarded DTLS 1.3 ciphertext on a DTLS 1.2 connection")

			return incomingPacketState{}, false, nil
		}

		return c.prepareCiphertextPacket(buf, rAddr, bufferLease, datagramContainsCID)
	}
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 && (!isPlaintextRecord13ContentType(protocol.ContentType(buf[0])) || len(buf) < recordlayer.FixedHeaderSize || buf[3] != 0 || buf[4] != 0) {
		c.log.Debug("discarded invalid DTLS 1.3 plaintext record")

		return incomingPacketState{}, false, nil
	}

	return c.prepareLegacyPacket(buf, rAddr, bufferLease)
}

func isPlaintextRecord13ContentType(contentType protocol.ContentType) bool {
	return contentType == protocol.ContentTypeAlert || contentType == protocol.ContentTypeHandshake || contentType == protocol.ContentTypeACK
}

func (c *Conn) prepareCiphertextPacket(buf []byte, rAddr net.Addr, bufferLease *readBufferLease, datagramContainsCID bool) (incomingPacketState, bool, error) {
	ciphertext, err := c.unmarshalCiphertextRecord(buf, datagramContainsCID)
	if err != nil {
		c.log.Debugf("discarded broken ciphertext packet: %v", err)

		return incomingPacketState{}, false, nil
	}

	if c.queueIfCipherSuiteUninitialized(
		rAddr,
		buf,
		bufferLease,
		"handshake not finished, queuing ciphertext packet",
	) {
		return incomingPacketState{}, false, nil
	}

	innerPlaintext, sequenceNumber, epoch, err := c.openCiphertextRecord(ciphertext)
	if err != nil {
		if errors.Is(err, errRecordOperational) {
			return incomingPacketState{}, false, err
		}
		if errors.Is(err, dtlserrors.ErrInvalidEpoch) {
			c.handleFutureCiphertextPacket(ciphertext.EpochLow(), dtlsstate.CommonState(c.state).RemoteEpoch(), rAddr, buf, bufferLease)
		}
		c.log.Debugf("%s: decrypt failed: %s", srvCliStr(dtlsstate.CommonState(c.state).IsClient), err)

		return incomingPacketState{}, false, nil
	}

	markPacketAsValid, ok := c.replayMarker(epoch, sequenceNumber, ^uint64(0))
	if !ok {
		return incomingPacketState{}, false, nil
	}

	prepared := incomingPacketState{
		raw:               buf,
		content:           innerPlaintext.Content,
		contentType:       innerPlaintext.RealType,
		number:            protocol.RecordNumber{Epoch: epoch, SequenceNumber: sequenceNumber},
		markPacketAsValid: markPacketAsValid,
		// The datagram's source address remains a candidate until the CID and
		// ciphertext have both been authenticated and replay checks confirm this
		// is the latest valid record.
		// https://datatracker.ietf.org/doc/html/rfc9146#section-6
		originalCID: len(ciphertext.ConnectionID()) > 0,
	}

	return prepared, true, nil
}

func (c *Conn) handleFutureCiphertextPacket(epochLow uint8, remoteEpoch uint64, rAddr net.Addr, buf []byte, bufferLease *readBufferLease) {
	if !c.queueableCiphertextEpoch(epochLow, remoteEpoch) {
		c.log.Debugf("discarded future ciphertext packet (epoch low: %d)", epochLow)

		return
	}
	if bufferLease != nil {
		if ok := bufferLease.enqueue(addrPkt{rAddr: rAddr, data: buf}); ok {
			c.log.Debug("received ciphertext packet of next epoch, queuing packet")
		}
	}
}

// Apply replay checks for both record formats and restored state.
func (c *Conn) replayMarker(epoch, sequenceNumber, maximum uint64) (func() bool, bool) {
	c.pruneReplayEpochs()
	if !c.passesReplayCutoff(epoch, sequenceNumber) {
		return nil, false
	}
	common := dtlsstate.CommonState(c.state)
	// Speculative plaintext records may be discarded after version selection.
	// Do not let them advance the replay window, including during hello reassembly.
	if common.LocalVersion == 0 && epoch == 0 {
		return func() bool { return false }, true
	}
	if common.ReplayDetector == nil {
		common.ReplayDetector = make(map[uint64]replaydetector.ReplayDetector)
	}
	if common.ReplayDetector[epoch] == nil {
		common.ReplayDetector[epoch] = replaydetector.New(c.replayProtectionWindow, maximum)
	}
	accept, ok := common.ReplayDetector[epoch].Check(sequenceNumber)
	if !ok {
		c.log.Debugf("discarded duplicated packet (epoch: %d, seq: %d)", epoch, sequenceNumber)

		return nil, false
	}

	if _, ok := c.state.(*dtlsstate.State12); ok && epoch != 0 {
		return func() bool {
			latest := accept()
			common.UpdateRemoteSequenceNumber(epoch, sequenceNumber)

			return latest
		}, true
	}

	return func() bool {
		latest := accept()

		return latest && epoch >= common.HighestRemoteEpoch()
	}, true
}

func (c *Conn) pruneReplayEpochs() {
	state, ok := c.state.(*dtlsstate.State13)
	if !ok || state.TrafficKeys == nil {
		return
	}
	state.RetainTrafficCounters(state.TrafficKeys)
	for epoch := range state.ReplayDetector {
		if epoch == 0 {
			continue
		}
		if _, retained := state.TrafficKeys.Read(epoch); !retained {
			delete(state.ReplayDetector, epoch)
		}
	}
}

func (c *Conn) passesReplayCutoff(epoch, sequenceNumber uint64) bool {
	if state, ok := c.state.(*dtlsstate.State12); ok && epoch != 0 && sequenceNumber < state.RemoteReplayCutoff {
		return false
	}
	if state, ok := c.state.(*dtlsstate.State13); ok {
		if cutoff, restored := state.ReplayCutoff[epoch]; restored && sequenceNumber <= cutoff {
			return false
		}
	}

	return true
}

func (c *Conn) queueIfCipherSuiteUninitialized(rAddr net.Addr, buf []byte, bufferLease *readBufferLease, message string) bool {
	if c.hasInboundRecordProtection() {
		return false
	}
	if bufferLease != nil {
		if ok := bufferLease.enqueue(addrPkt{rAddr: rAddr, data: buf}); ok {
			c.log.Debug(message)
		}
	}

	return true
}

func (c *Conn) hasInboundRecordProtection() bool {
	common := dtlsstate.CommonState(c.state)
	if state13, ok := c.state.(*dtlsstate.State13); ok && common.LocalVersion == protocol.Version1_3 {
		if state13.TrafficKeys == nil {
			return false
		}
		generation, found := state13.TrafficKeys.Read(max(common.RemoteEpoch(), dtlsflight13.EpochEarlyData))

		return found && generation.Protection != nil
	}

	state12, ok := c.state.(*dtlsstate.State12)

	return ok && common.CipherSuite != nil && state12.Protection != nil
}

func (c *Conn) prepareLegacyPacket(buf []byte, rAddr net.Addr, bufferLease *readBufferLease) (incomingPacketState, bool, error) {
	header, ok := c.unmarshalLegacyHeader(buf)
	if !ok {
		return incomingPacketState{}, false, nil
	}
	common := dtlsstate.CommonState(c.state)
	if !c.validLegacyEpoch(header) {
		return incomingPacketState{}, false, nil
	}
	if c.handleFutureLegacyPacket(header, rAddr, buf, bufferLease) {
		return incomingPacketState{}, false, nil
	}
	if common.LocalVersion == 0 && header.ContentType() == protocol.ContentTypeChangeCipherSpec {
		if bufferLease != nil {
			bufferLease.enqueue(addrPkt{rAddr: rAddr, data: buf})
		}

		return incomingPacketState{}, false, nil
	}

	return c.prepareLegacyContent(header, buf, rAddr, bufferLease)
}

func (c *Conn) prepareLegacyContent(header recordlayer.ParsedRecord, buf []byte, rAddr net.Addr, bufferLease *readBufferLease) (incomingPacketState, bool, error) {
	common := dtlsstate.CommonState(c.state)
	markPacketAsValid, ok := c.replayMarker(uint64(header.Epoch()), header.SequenceNumber(), recordlayer.MaxSequenceNumber)
	if !ok {
		return incomingPacketState{}, false, nil
	}

	contentType := header.ContentType()
	content := header.Payload()
	originalCID := false
	if header.Epoch() != 0 {
		var decryptOK bool
		var err error
		contentType, content, originalCID, decryptOK, err = c.decryptLegacyPacket(header, buf, rAddr, bufferLease)
		if err != nil {
			return incomingPacketState{}, false, err
		}
		if !decryptOK {
			return incomingPacketState{}, false, nil
		}
	}
	if contentType == protocol.ContentTypeACK && common.LocalVersion == protocol.Version1_2 {
		return incomingPacketState{}, false, nil
	}

	return incomingPacketState{raw: buf, content: content, contentType: contentType, number: protocol.RecordNumber{Epoch: uint64(header.Epoch()), SequenceNumber: header.SequenceNumber()}, markPacketAsValid: markPacketAsValid, originalCID: originalCID}, true, nil
}

func (c *Conn) validLegacyEpoch(header recordlayer.ParsedRecord) bool {
	// Discard old epoch-zero alerts following the earlier-epoch discard recommendation:
	// https://datatracker.ietf.org/doc/html/rfc9147#section-4.2.1
	// DTLS 1.2 requires accepting old epochs until the handshake completes:
	// https://datatracker.ietf.org/doc/html/rfc6347#section-4.1
	common := dtlsstate.CommonState(c.state)
	if common.LocalVersion == protocol.Version1_2 && header.Epoch() > 1 {
		return false
	}
	// Keep handshake retransmissions available for last-flight recovery.
	if header.Epoch() == 0 && c.isHandshakeCompletedSuccessfully() && header.ContentType() != protocol.ContentTypeHandshake {
		return false
	}
	if c.isOldPlaintextAlert(header) {
		c.log.Debug("discarded alert from the old plaintext epoch")

		return false
	}

	return true
}

func (c *Conn) isOldPlaintextAlert(header recordlayer.ParsedRecord) bool {
	common := dtlsstate.CommonState(c.state)

	return header.Epoch() == 0 && header.ContentType() == protocol.ContentTypeAlert && common.RemoteEpoch() != 0 &&
		(common.LocalVersion == protocol.Version1_3 || c.isHandshakeCompletedSuccessfully())
}

func (c *Conn) unmarshalLegacyHeader(buf []byte) (recordlayer.ParsedRecord, bool) {
	localCID := dtlsstate.CommonState(c.state).LocalConnectionIDForInboundRecords()
	header, err := recordlayer.ParseRecord(buf, len(localCID))
	if err != nil {
		// Decode error must be silently discarded
		// [RFC6347 Section-4.1.2.7]
		c.log.Debugf("discarded broken packet: %v", err)

		return recordlayer.ParsedRecord{}, false
	}

	return header, true
}

func (c *Conn) handleFutureLegacyPacket(header recordlayer.ParsedRecord, rAddr net.Addr, buf []byte, bufferLease *readBufferLease) bool {
	remoteEpoch := dtlsstate.CommonState(c.state).RemoteEpoch()
	if uint64(header.Epoch()) <= remoteEpoch {
		return false
	}
	if uint64(header.Epoch()) > c.maxQueueableFutureEpoch(remoteEpoch) {
		c.log.Debugf("discarded future packet (epoch: %d, seq: %d)",
			header.Epoch(), header.SequenceNumber(),
		)

		return true
	}
	if bufferLease != nil {
		if ok := bufferLease.enqueue(addrPkt{rAddr: rAddr, data: buf}); ok {
			c.log.Debug("received packet of next epoch, queuing packet")
		}
	}

	return true
}

func (c *Conn) decryptLegacyPacket(header recordlayer.ParsedRecord, buf []byte, rAddr net.Addr, bufferLease *readBufferLease) (protocol.ContentType, []byte, bool, bool, error) {
	if c.queueIfCipherSuiteUninitialized(
		rAddr,
		buf,
		bufferLease,
		"handshake not finished, queuing packet",
	) {
		return 0, nil, false, false, nil
	}

	if !c.validateLegacyCIDPresence(header) {
		return 0, nil, false, false, nil
	}

	decrypted, err := c.decryptLegacyRecord(header, header.Payload())
	if err != nil {
		if errors.Is(err, errRecordOperational) {
			return 0, nil, false, false, err
		}
		c.log.Debugf("%s: decrypt failed: %s", srvCliStr(dtlsstate.CommonState(c.state).IsClient), err)

		return 0, nil, false, false, nil
	}
	content := decrypted

	if header.ContentType() == protocol.ContentTypeConnectionID {
		innerContent, realType, _, err := recordlayer.ParseInnerPlaintext(content)
		if err != nil {
			c.log.Debugf("unpacking inner plaintext failed: %s", err)

			return 0, nil, false, false, nil
		}
		if len(innerContent) > maxPlaintextRecordLen {
			c.log.Debug("discarded oversized inner plaintext")

			return 0, nil, false, false, nil
		}

		return realType, innerContent, true, c.validateLegacyCID(header), nil
	}

	return header.ContentType(), content, false, c.validateLegacyCID(header), nil
}

func (c *Conn) validateLegacyCIDPresence(header recordlayer.ParsedRecord) bool {
	common := dtlsstate.CommonState(c.state)
	if len(common.LocalConnectionIDForInboundRecords()) == 0 || header.ContentType() == protocol.ContentTypeConnectionID {
		return true
	}

	c.log.Debug("discarded packet missing connection ID after value negotiated")

	return false
}

func (c *Conn) decryptLegacyRecord(
	header recordlayer.ParsedRecord,
	protected []byte,
) ([]byte, error) {
	state12, ok := c.state.(*dtlsstate.State12)
	common := dtlsstate.CommonState(c.state)
	if !ok || common.CipherSuite == nil || state12.Protection == nil {
		return nil, operationalProtectionError(dtlserrors.ErrCipherSuiteNotInit)
	}
	metadata, err := dtlsciphersuite.NewLegacyRecord(header.ContentType(), header.Version(), header.Epoch(), header.SequenceNumber(), header.ConnectionID())
	if err != nil {
		return nil, errRecordAuthentication
	}
	capabilities := common.CipherSuite.Capabilities()
	_, err = capabilities.PlaintextLenUpperBound(len(protected))
	if err != nil {
		return nil, errRecordAuthentication
	}
	plaintext, err := state12.Open(metadata, protected)
	if errors.Is(err, cryptosuite.ErrAuthenticationFailed) {
		return nil, errRecordAuthentication
	}
	if err != nil {
		return nil, operationalProtectionError(err)
	}
	if len(plaintext) > maxPlaintextRecordLen {
		return nil, errRecordAuthentication
	}
	if err = capabilities.ValidatePlaintextLen(len(protected), len(plaintext)); err != nil {
		return nil, operationalProtectionError(err)
	}

	return plaintext, nil
}

func (c *Conn) validateLegacyCID(header recordlayer.ParsedRecord) bool {
	if bytes.Equal(dtlsstate.CommonState(c.state).LocalConnectionIDForInboundRecords(), header.ConnectionID()) {
		return true
	}

	c.log.Debug("unexpected connection ID")

	return false
}

// Reassemble, acknowledge, and cache each protocol version.
func (c *Conn) bufferHandshakeRecord(content []byte, number protocol.RecordNumber, markPacketAsValid func() bool) (packetOutcome, bool, error) {
	if len(content) == 0 || !c.validHandshakeRecordEpoch(content, number.Epoch) {
		return packetOutcome{}, false, nil
	}
	c.syncFragmentBufferHandshakeSequence()
	result, err := c.fragmentBuffer.Push(number.Epoch, content)
	if err != nil {
		// Decode error must be silently discarded
		// [RFC6347 Section-4.1.2.7]
		c.log.Debugf("defragment failed: %s", err)

		return packetOutcome{}, false, nil
	}

	isLatestSeqNum := markPacketAsValid()
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 &&
		number.Epoch >= dtlsflight13.EpochHandshake {
		c.lock.Lock()
		c.queueHandshakeACK(content, number)
		c.lock.Unlock()
	}

	if err := c.cacheReassembledHandshakes(); err != nil {
		return packetOutcome{responseAlert: &alert.Alert{Level: alert.Fatal, Description: alert.InternalError}}, isLatestSeqNum, err
	}

	return packetOutcome{
		containsHandshake:     true,
		retransmit:            result.IsRetransmit,
		retransmitStart:       result.IsRetransmitStart,
		clientHelloRetransmit: c.isClientHelloRetransmit(content, number, result.IsRetransmit),
	}, isLatestSeqNum, nil
}

func (c *Conn) isClientHelloRetransmit(content []byte, number protocol.RecordNumber, isRetransmit bool) bool {
	common := dtlsstate.CommonState(c.state)

	return !common.IsClient && common.LocalVersion == protocol.Version1_2 &&
		number.Epoch == 0 && isRetransmit && c.handshakeCache.IsClientHelloRetransmit(content)
}

func (c *Conn) cacheReassembledHandshakes() error {
	common := dtlsstate.CommonState(c.state)
	for out, epoch := c.fragmentBuffer.Pop(); out != nil; out, epoch = c.fragmentBuffer.Pop() {
		header := &handshake.Header{}
		if err := header.Unmarshal(out); err != nil {
			c.log.Debugf("%s: handshake parse failed: %s", srvCliStr(common.IsClient), err)

			continue
		}
		if err := c.pushHandshake(out, epoch, header.MessageSequence, header.Type, !common.IsClient); err != nil {
			return err
		}
		if common.LocalVersion == protocol.Version1_3 && header.Type == handshake.TypeFinished {
			// Reassembly can run ahead of the state machine. Once Finished is
			// in order, only application epochs may use the following sequences.
			c.fragmentBuffer.AdvanceEpoch(dtlsflight13.EpochApplication)
		}
	}

	return nil
}

// Validate every fragment before any can advance reassembly or enter the cache.
// https://www.rfc-editor.org/rfc/rfc9147.html#section-6.1
func (c *Conn) validHandshakeRecordEpoch(content []byte, epoch uint64) bool {
	common := dtlsstate.CommonState(c.state)
	if common.LocalVersion != protocol.Version1_3 {
		return true
	}
	for len(content) != 0 {
		var header handshake.Header
		if header.Unmarshal(content) != nil || !c.validHandshakeFragmentEpoch(header, epoch) {
			return false
		}
		end := handshake.HeaderLength + int(header.FragmentLength)
		if end > len(content) {
			return false
		}
		content = content[end:]
	}

	return true
}

func (c *Conn) validHandshakeFragmentEpoch(header handshake.Header, epoch uint64) bool {
	switch header.Type {
	case handshake.TypeClientHello, handshake.TypeServerHello:
		if epoch != 0 {
			return false
		}
		common := dtlsstate.CommonState(c.state)
		if max(common.LocalEpoch(), common.RemoteEpoch()) >= dtlsflight13.EpochHandshake {
			// Old hellos may signal retransmission, but cannot consume a new sequence.
			return int(header.MessageSequence) < dtlsstate.HandshakeRecvSequence(c.state)
		}

		// Before keys are installed, only the expected hello or an old one
		// can be received. Future hellos must not reserve encrypted sequences.
		return int(header.MessageSequence) <= dtlsstate.HandshakeRecvSequence(c.state)
	case handshake.TypeNewSessionTicket, handshake.TypeKeyUpdate,
		handshake.TypeNewConnectionID, handshake.TypeRequestConnectionID:
		return epoch >= dtlsflight13.EpochApplication
	default:
		if epoch != dtlsflight13.EpochHandshake {
			return false
		}
		if dtlsstate.CommonState(c.state).RemoteEpoch() >= dtlsflight13.EpochApplication {
			// Retained handshake keys are for retransmissions of the final flight.
			return int(header.MessageSequence) < dtlsstate.HandshakeRecvSequence(c.state)
		}

		return true
	}
}

func (c *Conn) handleChangeCipherSpecRecord(prepared incomingPacketState, rAddr net.Addr, bufferLease *readBufferLease) bool {
	common := dtlsstate.CommonState(c.state)
	if prepared.number.Epoch != 0 || common.LocalVersion == protocol.Version1_3 {
		return false
	}
	if !c.hasInboundRecordProtection() {
		if bufferLease != nil {
			if ok := bufferLease.enqueue(addrPkt{rAddr: rAddr, data: prepared.raw}); ok {
				c.log.Debugf("CipherSuite not initialized, queuing packet")
			}
		}

		return false
	}

	if prepared.number.Epoch >= 0xffff {
		return false
	}
	newRemoteEpoch := prepared.number.Epoch + 1
	c.log.Tracef("%s: <- ChangeCipherSpec (epoch: %d)", srvCliStr(common.IsClient), newRemoteEpoch)
	if common.RemoteEpoch() != prepared.number.Epoch {
		return false
	}

	c.setRemoteEpoch(newRemoteEpoch)
	// Replay records that overtook ChangeCipherSpec after this datagram.
	// Handshake-driven replay already drains its queue.
	if bufferLease != nil {
		c.replayPending.Store(true)
	}

	return prepared.markPacketAsValid()
}

// Route early, detached, and established application data.
func (c *Conn) handleApplicationDataRecord(ctx context.Context, content *protocol.ApplicationData, prepared incomingPacketState) (bool, packetOutcome, error) {
	if prepared.number.Epoch == 0 {
		return false, packetOutcome{responseAlert: &alert.Alert{Level: alert.Fatal, Description: alert.UnexpectedMessage}}, dtlserrors.ErrApplicationDataEpochZero
	}
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 && prepared.number.Epoch == dtlsflight13.EpochHandshake {
		return false, packetOutcome{responseAlert: &alert.Alert{Level: alert.Fatal, Description: alert.UnexpectedMessage}}, dtlserrors.ErrInvalidContentType
	}
	if ok, err := c.acceptEarlyApplicationData(prepared.number.Epoch, uint64(len(content.Data))); !ok || err != nil {
		outcome := packetOutcome{}
		if err != nil {
			outcome.responseAlert = &alert.Alert{Level: alert.Fatal, Description: alert.UnexpectedMessage}
		}

		return false, outcome, err
	}

	return c.deliverApplicationDataRecord(ctx, content, prepared)
}

func (c *Conn) deliverApplicationDataRecord(ctx context.Context, content *protocol.ApplicationData, prepared incomingPacketState) (bool, packetOutcome, error) {
	isLatestSeqNum := prepared.markPacketAsValid()
	if c.detached != nil {
		early := dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 && prepared.number.Epoch == dtlsflight13.EpochEarlyData
		c.detached.publishApplicationData(content.Data, early)

		return isLatestSeqNum, packetOutcome{}, nil
	}
	if c.queueEarlyData(content.Data) {
		return isLatestSeqNum, packetOutcome{}, nil
	}
	// Read waits for handshake completion; keep the reader free to process Finished.
	if !c.isHandshakeCompletedSuccessfully() {
		select {
		case c.decrypted <- content.Data:
		default:
		}

		return isLatestSeqNum, packetOutcome{}, nil
	}
	select {
	case c.decrypted <- content.Data:
	case <-c.closed.Done():
	case <-ctx.Done():
	}

	return isLatestSeqNum, packetOutcome{}, nil
}

func (c *Conn) handleRecordContent(ctx context.Context, content protocol.Content, prepared incomingPacketState, rAddr net.Addr, bufferLease *readBufferLease) (bool, packetOutcome, error) {
	switch content := content.(type) {
	case *protocol.ACK:
		// During the handshake, the ACK epoch must cover every acknowledged record.
		// Validate the entire ACK before applying it.
		// https://datatracker.ietf.org/doc/html/rfc9147#section-7
		for _, record := range content.Records {
			if !c.isHandshakeCompletedSuccessfully() && record.Epoch > prepared.number.Epoch {
				c.log.Debug("discarded ACK for a record from a higher epoch")

				return false, packetOutcome{}, nil
			}
		}
		isLatestSeqNum := prepared.markPacketAsValid()

		return isLatestSeqNum, packetOutcome{receivedACK: &protocol.ACK{Records: append([]protocol.RecordNumber(nil), content.Records...)}}, nil
	case *alert.Alert:
		return c.handleAlertRecord(content, prepared.markPacketAsValid)
	case *protocol.ChangeCipherSpec:
		return c.handleChangeCipherSpecRecord(prepared, rAddr, bufferLease), packetOutcome{}, nil
	case *protocol.ApplicationData:
		return c.handleApplicationDataRecord(ctx, content, prepared)
	case *protocol.ReturnRoutabilityCheck:
		return returnRoutabilityConn{conn: c}.HandleRecord(ctx, content, prepared, rAddr)
	default:
		return false, packetOutcome{responseAlert: &alert.Alert{Level: alert.Fatal, Description: alert.UnexpectedMessage}}, fmt.Errorf("%w: %d", dtlserrors.ErrUnhandledContextType, content.ContentType())
	}
}

func (c *Conn) handleAlertRecord(content *alert.Alert, markPacketAsValid func() bool) (bool, packetOutcome, error) {
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
		switch content.Description {
		case alert.CloseNotify, alert.UserCanceled:
			content.Level = alert.Warning
		default:
			content.Level = alert.Fatal
		}
	}
	c.log.Tracef("%s: <- %s", srvCliStr(dtlsstate.CommonState(c.state).IsClient), content.String())
	var responseAlert *alert.Alert
	if content.Level == alert.Warning && content.Description == alert.CloseNotify {
		c.closeNotifyReceived.Store(true)
		// Respond with a close_notify [RFC5246 Section 7.2.1]
		responseAlert = &alert.Alert{Level: alert.Warning, Description: alert.CloseNotify}
	}
	markPacketAsValid()

	return false, packetOutcome{responseAlert: responseAlert}, &alertError{content}
}

func unmarshalRecordContent(contentType protocol.ContentType, data []byte) (protocol.Content, error) {
	var content protocol.Content
	switch contentType {
	case protocol.ContentTypeChangeCipherSpec:
		content = &protocol.ChangeCipherSpec{}
	case protocol.ContentTypeAlert:
		content = &alert.Alert{}
	case protocol.ContentTypeApplicationData:
		content = &protocol.ApplicationData{}
	case protocol.ContentTypeACK:
		content = &protocol.ACK{}
	case protocol.ContentTypeReturnRoutabilityCheck:
		content = &protocol.ReturnRoutabilityCheck{}
	default:
		return nil, dtlserrors.ErrInvalidContentType
	}
	if err := content.Unmarshal(data); err != nil {
		return nil, err
	}

	return content, nil
}

func (c *Conn) handleIncomingPacket(ctx context.Context, buf []byte, rAddr net.Addr, bufferLease *readBufferLease, datagramContainsCID bool) (packetOutcome, error) {
	if len(buf) == 0 {
		return packetOutcome{}, nil
	}

	prepared, ok, err := c.prepareIncomingPacket(buf, rAddr, bufferLease, datagramContainsCID)
	if err != nil {
		return packetOutcome{}, err
	}
	if !ok {
		return packetOutcome{}, nil
	}
	prepared.markPacketAsValid = c.rrc.WrapReplayMarker(prepared.markPacketAsValid, rAddr, len(buf), c.RemoteAddr, c.cidPathMigrationPolicy == CIDPathMigrationRRC && dtlsstate.CommonState(c.state).RRCNegotiated)
	if prepared.contentType == protocol.ContentTypeHandshake {
		outcome, isLatestSeqNum, cacheErr := c.bufferHandshakeRecord(
			prepared.content,
			prepared.number,
			prepared.markPacketAsValid,
		)
		returnRoutabilityConn{conn: c}.HandleCandidate(ctx, dtlsstate.CommonState(c.state).RRCNegotiated, prepared.originalCID, isLatestSeqNum, rAddr)

		return outcome, cacheErr
	}

	content, err := unmarshalRecordContent(prepared.contentType, prepared.content)
	if err != nil {
		return packetOutcome{
			responseAlert: &alert.Alert{Level: alert.Fatal, Description: alert.DecodeError},
		}, err
	}

	isLatestSeqNum, outcome, err := c.handleRecordContent(ctx, content, prepared, rAddr, bufferLease)
	if err != nil || outcome.responseAlert != nil {
		return outcome, err
	}

	returnRoutabilityConn{conn: c}.HandleCandidate(ctx, dtlsstate.CommonState(c.state).RRCNegotiated, prepared.originalCID, isLatestSeqNum, rAddr)

	return outcome, nil
}

func (c *Conn) processIncomingPacket(ctx context.Context, buf []byte, rAddr net.Addr, bufferLease *readBufferLease, datagramContainsCID bool) (packetOutcome, error) {
	outcome, err := c.handleIncomingPacket(ctx, buf, rAddr, bufferLease, datagramContainsCID)
	if outcome.responseAlert != nil {
		responseAlert := outcome.responseAlert
		if alertErr := c.notify(ctx, responseAlert.Level, responseAlert.Description); alertErr != nil && err == nil {
			err = alertErr
		}
	}

	var receivedAlert *alertError
	if errors.As(err, &receivedAlert) {
		if receivedAlert.IsFatalOrCloseNotify() {
			return packetOutcome{}, receivedAlert
		}
		if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
			return outcome, nil
		}
	}

	return outcome, err
}

func (c *Conn) syncFragmentBufferHandshakeSequence() {
	handshakeRecvSequence := dtlsstate.HandshakeRecvSequence(c.state)
	if c.fragmentBuffer == nil || handshakeRecvSequence <= 0 ||
		handshakeRecvSequence > int(^uint16(0)) {
		return
	}

	c.fragmentBuffer.AdvanceTo(uint16(handshakeRecvSequence))
}

func (c *Conn) recvHandshake() <-chan dtlshandshake.RecvHandshakeState {
	if c.detached != nil && !c.detached.quiescentSkip.CompareAndSwap(true, false) {
		c.detached.markQuiescent()
	}

	return c.handshakeRecv
}

func (c *Conn) signalHandshakeQuiescent() {
	if c.detached != nil {
		c.detached.markQuiescent()
	}
}

func (c *Conn) signalHandshakeTerminated(err error) {
	if c.detached != nil {
		c.detached.connectionTerminated(err)
	}
}

func (c *Conn) notify(ctx context.Context, level alert.Level, desc alert.Description) error {
	common := dtlsstate.CommonState(c.state)
	if level == alert.Fatal && len(common.SessionID) > 0 { //nolint:nestif
		if common.LocalVersion == protocol.Version1_2 {
			// According to the RFC, we need to delete the stored session.
			// https://datatracker.ietf.org/doc/html/rfc5246#section-7.2
			if c.handshakeConfig.HasSessionStore {
				c.log.Tracef("clean invalid session: %s", common.SessionID)
				if err := c.handshakeConfig.DelSession(c.sessionKey()); err != nil {
					return err
				}
			}
		}
	}

	outbound := &dtlsflight.Outbound{
		Epoch: common.LocalEpoch(),
		Content: &alert.Alert{
			Level:       level,
			Description: desc,
		},
	}
	// DTLS 1.3 protects alerts as soon as handshake traffic keys are in use.
	if c.isHandshakeCompletedSuccessfully() ||
		(common.LocalVersion == protocol.Version1_3 && common.LocalEpoch() >= dtlsflight13.EpochHandshake) {
		outbound.Protection = dtlsflight.ProtectionCiphertext
	}

	return c.writePackets(ctx, []*dtlsflight.Outbound{outbound})
}

func (c *Conn) isHandshakeCompletedSuccessfully() bool {
	return c.handshakeEstablished != nil && c.handshakeEstablished.Established()
}

func (c *Conn) negotiateVersionServer(ctx context.Context) error {
	for {
		c.signalHandshakeQuiescent()
		if err := c.readAndBufferNoFSM(ctx); err != nil {
			return err
		}
		if ok, err := c.pickVersionFromClientHello(); err != nil {
			var negotiationAlert *alert.Alert
			errors.As(err, &negotiationAlert)
			if alertErr := c.notify(ctx, negotiationAlert.Level, negotiationAlert.Description); alertErr != nil {
				return errors.Join(err, alertErr)
			}

			return err
		} else if ok {
			return nil
		}
		// ClientHello not yet (fully) received; keep reading.
	}
}

func (c *Conn) negotiateVersionClient(ctx context.Context) ([]*dtlsflight.Outbound, error) {
	gen, _, ok := dtlsflight13.GetGenerator(dtlsflight13.Flight1)
	if !ok {
		return nil, dtlserrors.ErrInvalidFlight
	}
	state13 := dtlsstate.Activate13(c.state)
	c.state = state13
	session12, err := c.offerSession12(state13)
	if err != nil {
		return nil, err
	}
	pkts, dtlsAlert, err := gen(adaptFlightConn(c), state13, c.handshakeCache, c.handshakeConfig,
		dtlshandshake.NewTranscript().FinalizeClientHello)
	if dtlsAlert != nil {
		if alertErr := c.notify(ctx, dtlsAlert.Level, dtlsAlert.Description); alertErr != nil && err == nil {
			err = alertErr
		}
	}
	if err != nil {
		return nil, err
	}

	c.stampHandshakeSequence(pkts)
	if err = dtlshandshake.ValidateClientHelloInitialFlights(pkts); err != nil {
		return nil, err
	}
	if err = c.writePackets(ctx, pkts); err != nil {
		return nil, err
	}

	flights, err := c.waitVersionNegotiation(ctx, pkts)
	if err != nil {
		return nil, err
	}
	c.resumeOfferedSession12(session12)

	return flights, nil
}

// offerSession12 puts a cached DTLS 1.2 session in legacy_session_id, so a
// DTLS 1.2 server can resume it. Nothing has been sent yet, so a session store
// error needs no alert.
//
// https://www.rfc-editor.org/rfc/rfc9147#section-5.3
func (c *Conn) offerSession12(state13 *dtlsstate.State13) (*dtlsstate.Session, error) {
	session, _, err := dtlsflight12.ResumableSession(adaptFlightConn(c), c.handshakeConfig)
	if err != nil || session == nil {
		return nil, err
	}
	state13.SessionID = session.ID

	return session, nil
}

// resumeOfferedSession12 restores the offered session after the server selects
// DTLS 1.2, because switching to the DTLS 1.2 state drops it.
func (c *Conn) resumeOfferedSession12(session *dtlsstate.Session) {
	if state12, ok := c.state.(*dtlsstate.State12); ok && session != nil {
		dtlsflight12.ResumeSession(state12, session)
	}
}

func (c *Conn) waitVersionNegotiation(ctx context.Context, pkts []*dtlsflight.Outbound) ([]*dtlsflight.Outbound, error) {
	interval := c.handshakeConfig.InitialRetransmitInterval
	// Preserve the flight's retry deadline across reads, including discarded datagrams.
	// DTLS 1.2: partial reads do not reset the timer:
	// https://www.rfc-editor.org/rfc/rfc6347.html#section-4.2.4
	// DTLS 1.3: Figure 11 keeps ordinary record reception in WAITING and the timer
	// is armed on sending only:
	// https://www.rfc-editor.org/rfc/rfc9147.html#section-5.8.1
	retryDeadline := time.Now().Add(interval)
	for {
		timedOut, err := c.readVersionNegotiationResponse(ctx, time.Until(retryDeadline))
		if err != nil {
			return nil, err
		}
		if timedOut {
			if err := c.writePackets(ctx, pkts); err != nil {
				return nil, err
			}
			if !c.handshakeConfig.DisableRetransmitBackoff {
				interval = min(2*interval, 60*time.Second)
			}
			retryDeadline = time.Now().Add(interval)

			continue
		}
		if ok, err := c.pickVersionFromServerResponse(); err != nil {
			var negotiationAlert *alert.Alert
			errors.As(err, &negotiationAlert)
			if alertErr := c.notify(ctx, negotiationAlert.Level, negotiationAlert.Description); alertErr != nil {
				return nil, errors.Join(err, alertErr)
			}

			return nil, err
		} else if ok {
			return pkts, nil
		}
		// ServerHello or HelloVerifyRequest not yet (fully) received; keep reading.
	}
}

// readVersionNegotiationResponse keeps the initial ClientHello flight retryable
// before version negotiation has selected a handshake state machine.
func (c *Conn) readVersionNegotiationResponse(ctx context.Context, timeout time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// An Incoming datagrams shouldn't postpone an already-due retransmission.
	if timeout <= 0 {
		return true, nil
	}
	c.signalHandshakeQuiescent()
	readCtx, cancel := context.WithCancelCause(ctx)
	timer := c.handshakeConfig.NewTimer(timeout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-timer.C():
			cancel(context.DeadlineExceeded)
		case <-readCtx.Done():
		}
	}()
	err := c.readAndBufferNoFSM(readCtx)
	timer.Stop()
	cause := context.Cause(readCtx)
	cancel(nil)
	<-done
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	// A read may deliver a datagram or another error concurrently with expiry.
	if errors.Is(err, context.Canceled) && errors.Is(cause, context.DeadlineExceeded) {
		return true, nil
	}

	return false, err
}

// pickVersionFromClientHello inspects the handshake cache for incoming
// ClientHello and, if found, sets localVersion and remoteVersions.
// Returns true once the version can be decided.
func (c *Conn) pickVersionFromClientHello() (bool, error) {
	pull := c.handshakeCache.FullPullMapItems(0, dtlsstate.CommonState(c.state).CipherSuite,
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeClientHello, Epoch: c.handshakeConfig.InitialEpoch, IsClient: true, Optional: false},
	)
	if pull.Err != nil {
		return false, pull.Err
	}
	if !pull.Ready {
		return false, nil
	}
	ch, ok := pull.Messages[handshake.TypeClientHello].(*handshake.MessageClientHello)
	if !ok {
		return false, nil
	}
	remote := dtlsflight.ClientHelloVersions(ch)

	chosen, ok := dtlsconfig.SelectVersion(remote, c.handshakeConfig.MinVersion, c.handshakeConfig.MaxVersion)
	if !ok {
		return false, fmt.Errorf("%w: %w", dtlserrors.ErrNoCommonProtocolVersion, &alert.Alert{Level: alert.Fatal, Description: alert.ProtocolVersion})
	}

	c.setNegotiatedVersion(remote, chosen)

	return true, nil
}

// pickVersionFromServerResponse inspects the handshake cache for the server's
// response to our ClientHello and, if found, sets localVersion and
// remoteVersions. Returns true once the version can be pinned down.
//
// Handling:
//   - ServerHello with supported_versions: finds match (1.2 or 1.3).
//   - ServerHello without supported_versions: fall back to ServerHello.Version.
//   - HelloVerifyRequest (1.2 cookie request): version is 1.2.
func (c *Conn) pickVersionFromServerResponse() (bool, error) {
	pull := c.handshakeCache.FullPullMapOneOfItems(
		0,
		dtlsstate.CommonState(c.state).CipherSuite,
		dtlsflight.HandshakeCachePullRule{
			Typ: handshake.TypeServerHello, Epoch: c.handshakeConfig.InitialEpoch, IsClient: false,
		},
		dtlsflight.HandshakeCachePullRule{
			Typ: handshake.TypeHelloVerifyRequest, Epoch: c.handshakeConfig.InitialEpoch, IsClient: false,
		},
	)
	if pull.Err != nil {
		return false, pull.Err
	}
	if !pull.Ready {
		return false, nil
	}

	if sh, ok := pull.Messages[handshake.TypeServerHello].(*handshake.MessageServerHello); ok {
		if err := c.pickVersionFromServerHello(sh); err != nil {
			return false, err
		}

		return true, nil
	}

	if _, ok := pull.Messages[handshake.TypeHelloVerifyRequest].(*handshake.MessageHelloVerifyRequest); ok {
		// HelloVerifyRequest does not negotiate the protocol version.
		// https://www.rfc-editor.org/rfc/rfc6347.html#section-4.2.1
		if err := c.selectRemoteVersion([]protocol.Version{protocol.Version1_2}); err != nil {
			return false, err
		}

		return true, nil
	}

	return false, nil
}

func (c *Conn) pickVersionFromServerHello(sh *handshake.MessageServerHello) error {
	common := dtlsstate.CommonState(c.state)
	if err := negotiation.ValidateServerHelloResponse(
		common.LocalClientHelloSnapshots.Current(),
		sh,
	); err != nil {
		return err
	}
	remote, err := remoteVersionsFromServerHello(sh)
	if err != nil {
		return err
	}

	return c.selectRemoteVersion(remote)
}

func remoteVersionsFromServerHello(sh *handshake.MessageServerHello) ([]protocol.Version, error) {
	remote, seenSupportedVersions, err := dtlsflight13.ServerHelloSelectedVersions(sh.Extensions)
	if dtlsflight13.IsHelloRetryRequest(sh) {
		return remoteVersionsFromHelloRetryRequest(remote, seenSupportedVersions, err)
	}
	if err != nil {
		return nil, fmt.Errorf(
			"%w: %w",
			err,
			&alert.Alert{Level: alert.Fatal, Description: alert.IllegalParameter},
		)
	}
	if !seenSupportedVersions {
		return []protocol.Version{sh.Version}, nil
	}

	return remote, nil
}

func remoteVersionsFromHelloRetryRequest(remote []protocol.Version, seenSupportedVersions bool, err error) ([]protocol.Version, error) {
	if err != nil {
		return nil, fmt.Errorf("%w: %w", dtlserrors.ErrInvalidHelloRetryRequest, &alert.Alert{Level: alert.Fatal, Description: alert.IllegalParameter})
	}
	if !seenSupportedVersions {
		return nil, fmt.Errorf("%w: %w", dtlserrors.ErrInvalidHelloRetryRequest, &alert.Alert{Level: alert.Fatal, Description: alert.MissingExtension})
	}
	if remote[0] != protocol.Version1_3 {
		return nil, fmt.Errorf("%w: %w", dtlserrors.ErrUnsupportedProtocolVersion, &alert.Alert{Level: alert.Fatal, Description: alert.ProtocolVersion})
	}

	return remote, nil
}

func (c *Conn) selectRemoteVersion(remote []protocol.Version) error {
	chosen, ok := dtlsconfig.SelectVersion(remote, c.handshakeConfig.MinVersion, c.handshakeConfig.MaxVersion)
	if !ok {
		return fmt.Errorf("%w: %w", dtlserrors.ErrNoCommonProtocolVersion, &alert.Alert{Level: alert.Fatal, Description: alert.ProtocolVersion})
	}
	if dtlsstate.CommonState(c.state).IsClient && c.handshakeConfig.ECHConfigList != nil && chosen != protocol.Version1_3 {
		return fmt.Errorf("%w: %w", dtlserrors.ErrUnsupportedProtocolVersion, &alert.Alert{Level: alert.Fatal, Description: alert.ProtocolVersion})
	}
	c.setNegotiatedVersion(remote, chosen)

	return nil
}

func (c *Conn) setNegotiatedVersion(remote []protocol.Version, chosen protocol.Version) {
	common := dtlsstate.CommonState(c.state)
	wasUnselected := common.LocalVersion == 0
	common.RemoteVersions = remote
	common.LocalVersion = chosen
	if chosen == protocol.Version1_3 {
		c.state = dtlsstate.Activate13(c.state)
		if wasUnselected && c.handshakeCache != nil {
			// Only the peer's initial hello was needed to choose the version.
			// Drop speculative later messages and fragments, including any
			// sequence progress they made before epoch checks were active.
			c.handshakeCache.DiscardRemoteAfter(0, !common.IsClient)
			c.fragmentBuffer = dtlsfragmentbuffer.New()
			if _, ok := c.handshakeCache.PullExact(0, !common.IsClient); ok {
				c.fragmentBuffer.AdvanceTo(1)
			}
		}

		return
	}

	c.state = dtlsstate.Activate12(c.state)
}

// stampHandshakeSequence assigns the DTLS message_sequence to each handshake
// record in pkts. This is the subset of handshakeFSM.prepare()'s bookkeeping
// that generated dual-stack packets need before being passed to writePackets.
func (c *Conn) stampHandshakeSequence(pkts []*dtlsflight.Outbound) {
	epoch := c.handshakeConfig.InitialEpoch
	for _, p := range pkts {
		p.Epoch += epoch
		if h, ok := p.Content.(*handshake.Handshake); ok {
			h.Header.MessageSequence = dtlsstate.NextHandshakeSendSequence(c.state)
		}
	}
}

// primeHandshakeRecv sends a single recvHandshakeState to the FSM so that its
// wait state parses messages already pushed into handshakeCache during the
// dual-stack version negotiation mode. Without this, the FSM would block until
// its retransmit timer fires, since readAndBufferNoFSM does not signal.
// The send blocks until the FSM reaches wait() or the handshake is torn down.
func (c *Conn) primeHandshakeRecv(ctx context.Context) {
	s := dtlshandshake.RecvHandshakeState{
		Done:         make(chan struct{}),
		IsRetransmit: false,
	}
	select {
	case c.handshakeRecv <- s:
		select {
		case <-s.Done:
		case <-ctx.Done():
		case <-c.fsm.Done():
		}
	case <-ctx.Done():
	case <-c.fsm.Done():
	}
}

// readAndBufferNoFSM is a variant of readAndBuffer used during the dual-stack
// version negotiation phase. It reads and processes a datagram, but does not
// signal an FSM (there is none yet) or wait for its Done channel.
func (c *Conn) readAndBufferNoFSM(ctx context.Context) error {
	_, err := c.readAndProcessDatagram(ctx)

	return err
}

func (c *Conn) classifyReadLoopError(err error) readLoopErrorAction {
	if c.detached != nil && c.isConnectionClosed() {
		return readLoopStop
	}
	var receivedAlert *alertError
	if errors.As(err, &receivedAlert) {
		return c.classifyReadAlert(receivedAlert)
	}

	if errors.Is(err, dtlserrors.ErrHandshakeCacheOverflow) && dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
		return readLoopCloseAndStop
	}
	if errors.Is(err, recordlayer.ErrInvalidPacketLength) {
		// Decode error must be silently discarded [RFC6347 Section-4.1.2.7].
		return readLoopContinue
	}

	return c.classifyTransportError(err)
}

func (c *Conn) classifyTransportError(err error) readLoopErrorAction {
	switch {
	case errors.Is(err, context.Canceled) && !c.isConnectionClosed():
		return readLoopCloseAndStop
	case errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, context.Canceled),
		errors.Is(err, io.EOF),
		errors.Is(err, net.ErrClosed):
		return readLoopStop
	case c.isHandshakeCompletedSuccessfully():
		return readLoopDeliverAndContinue
	default:
		return readLoopStop
	}
}

func (c *Conn) classifyReadAlert(receivedAlert *alertError) readLoopErrorAction {
	if receivedAlert.IsFatalOrCloseNotify() {
		return readLoopCloseAndStop
	}
	if c.isHandshakeCompletedSuccessfully() {
		return readLoopDeliverAndContinue
	}

	return readLoopContinue
}

func (c *Conn) deliverReadError(ctx context.Context, err error) {
	// Detached connections have no Read consumer. Fatal errors use the terminal event.
	if c.detached != nil {
		return
	}
	select {
	case c.decrypted <- err:
	case <-c.closed.Done():
	case <-ctx.Done():
	}
}

//nolint:contextcheck
func (c *Conn) handshake(ctx context.Context, start handshakeStart) error {
	if err := c.setupHandshakeFSM(start); err != nil {
		return err
	}

	ctxRead, cancelRead := context.WithCancel(context.Background())
	ctxHs, cancel := context.WithCancel(context.Background())
	if c.detached != nil && start.postSetup != nil {
		c.detached.quiescentSkip.Store(true)
	}

	c.closeLock.Lock()
	c.cancelHandshaker = cancel
	c.cancelHandshakeReader = cancelRead
	c.closeLock.Unlock()

	firstErr := make(chan error, 1)

	var handshakeLoopsFinished sync.WaitGroup
	handshakeLoopsFinished.Add(2)
	c.closeLock.Lock()
	c.handshakeLoops = &handshakeLoopsFinished
	c.closeLock.Unlock()

	// Handshake routine should be live until close.
	// The other party may request retransmission of the last flight to cope with packet drop.
	go func() {
		defer handshakeLoopsFinished.Done()
		c.runHandshakeFSM(ctxHs, start.fsmState, firstErr)
	}()

	go func() {
		defer func() {
			if c.isHandshakeCompletedSuccessfully() {
				// Escaping read loop.
				// It's safe to close the decrypted channel now.
				close(c.decrypted)
			}

			// Force stop handshaker when the underlying connection is closed.
			cancel()
		}()
		defer handshakeLoopsFinished.Done()
		if start.postSetup != nil {
			start.postSetup(ctxHs)
		}
		c.runHandshakeReader(ctxRead, firstErr)
	}()

	select {
	case err := <-firstErr:
		cancelRead()
		cancel()
		handshakeLoopsFinished.Wait()

		return c.translateHandshakeCtxError(err)
	case <-ctx.Done():
		cancelRead()
		cancel()
		handshakeLoopsFinished.Wait()

		return c.translateHandshakeCtxError(ctx.Err())
	case <-c.handshakeEstablished.Done():
		return nil
	}
}

func (c *Conn) setupHandshakeFSM(start handshakeStart) error {
	if dtlsstate.CommonState(c.state).LocalVersion == protocol.Version1_3 {
		if err := c.setupHandshakeFSM13(start); err != nil {
			return err
		}
	} else {
		if err := c.setupHandshakeFSM12(start); err != nil {
			return err
		}
	}

	return nil
}

//nolint:contextcheck
func (c *Conn) runHandshakeFSM(ctxHs context.Context, initialState dtlshandshake.State, firstErr chan<- error) {
	err := c.fsm.Run(ctxHs, handshakeConn{c}, initialState)
	if !errors.Is(err, context.Canceled) {
		c.signalHandshakeTerminated(err)
		select {
		case firstErr <- err:
		default:
		}
	}
}

//nolint:contextcheck
func (c *Conn) runHandshakeReader(ctxRead context.Context, firstErr chan<- error) {
	for {
		err := c.readAfterStart(ctxRead)
		if err == nil {
			continue
		}

		action := c.classifyReadLoopError(err)
		if action == readLoopContinue {
			c.signalHandshakeQuiescent()

			continue
		}
		if action == readLoopDeliverAndContinue {
			c.deliverReadError(ctxRead, err)
			c.signalHandshakeQuiescent()

			continue
		}

		select {
		case firstErr <- err:
		default:
		}

		if !errors.Is(err, context.Canceled) {
			c.signalHandshakeTerminated(err)
		}
		if action == readLoopCloseAndStop {
			if errors.Is(err, context.Canceled) {
				c.log.Trace("handshake timeouts - closing underlying connection")
			}
			_ = c.close(false) //nolint:contextcheck
		}

		return
	}
}

func (c *Conn) setupHandshakeFSM13(start handshakeStart) error {
	state13, err := dtlsstate.As13(c.state)
	if err != nil {
		return err
	}
	fsm, err := dtlshandshake.NewFSM13(state13, c.handshakeCache, c.handshakeConfig, start.flight13, start.flights, c.handshakeEstablished)
	if err != nil {
		return err
	}
	c.fsm = fsm

	return nil
}

func (c *Conn) setupHandshakeFSM12(start handshakeStart) error {
	state12, err := dtlsstate.As12(c.state)
	if err != nil {
		return err
	}
	c.fsm = dtlshandshake.NewFSM12(state12, c.handshakeCache, c.handshakeConfig, start.flight12, start.flights, c.handshakeEstablished)

	return nil
}

func (c *Conn) translateHandshakeCtxError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) && c.isHandshakeCompletedSuccessfully() {
		return nil
	}

	return fmt.Errorf("handshake failed: %w", err)
}

func (c *Conn) close(byUser bool) error {
	c.closeLock.Lock()
	cancelHandshaker := c.cancelHandshaker
	cancelHandshakeReader := c.cancelHandshakeReader
	closedByUser := c.connectionClosedByUser
	if byUser {
		c.connectionClosedByUser = true
	}
	isClosed := c.isConnectionClosed()
	if !isClosed {
		c.closed.Close()
	}
	c.closeLock.Unlock()

	cancelHandshaker()
	cancelHandshakeReader()

	if closedByUser || isClosed {
		return nil
	}

	if c.isHandshakeCompletedSuccessfully() {
		if byUser {
			// Discard error from notify() to return non-error on user Close()
			// even if the underlying connection is already closed.
			_ = c.notify(context.Background(), alert.Warning, alert.CloseNotify)
		}
		if !c.exporting.Load() {
			c.clearConnectionIDs()
		}
	}

	if c.detached != nil {
		return nil
	}

	return c.nextConn.Close()
}

func (c *Conn) isConnectionClosed() bool {
	return c.closed.Err() != nil
}

func (c *Conn) setLocalEpoch(epoch uint64) {
	dtlsstate.CommonState(c.state).SetLocalEpoch(epoch)
}

func (c *Conn) setRemoteEpoch(epoch uint64) {
	dtlsstate.CommonState(c.state).SetRemoteEpoch(epoch)
}

func (c *Conn) commitLocalKeyUpdate(generation *dtlsstate.TrafficGeneration) error {
	c.writeLock.Lock()
	defer c.writeLock.Unlock()
	c.lock.Lock()
	defer c.lock.Unlock()

	state13, ok := c.state.(*dtlsstate.State13)
	if !ok || state13.TrafficKeys == nil {
		return dtlserrors.ErrInvalidProtocolVersionState
	}
	current, _ := state13.TrafficKeys.CurrentWrite()
	if err := validateNextWriteGeneration(current, generation, state13.LocalEpoch()); err != nil {
		return err
	}

	state13.TrafficKeys.Install(generation, nil)
	state13.SetLocalEpoch(generation.Epoch)

	return nil
}

func validateNextWriteGeneration(
	current, next *dtlsstate.TrafficGeneration,
	localEpoch uint64,
) error {
	if current == nil || next == nil {
		return dtlserrors.ErrInvalidEpoch
	}
	if current.Epoch == ^uint64(0) || current.Generation == ^uint64(0) {
		return dtlserrors.ErrEpochOverflow
	}
	if current.Epoch != localEpoch || next.Epoch != current.Epoch+1 || next.Generation != current.Generation+1 {
		return dtlserrors.ErrInvalidEpoch
	}

	return nil
}

// LocalAddr implements net.Conn.LocalAddr.
func (c *Conn) LocalAddr() net.Addr {
	if c.detached != nil {
		return nil
	}

	return c.nextConn.LocalAddr()
}

// RemoteAddr implements net.Conn.RemoteAddr.
func (c *Conn) RemoteAddr() net.Addr {
	c.lock.RLock()
	defer c.lock.RUnlock()

	return c.rAddr
}

func (c *Conn) sessionKey() []byte {
	common := dtlsstate.CommonState(c.state)
	if common.IsClient {
		// As ServerName can be like 0.example.com, it's better to add
		// delimiter character which is not allowed to be in
		// neither address or domain name.
		return []byte(c.rAddr.String() + "_" + c.handshakeConfig.ServerName)
	}

	return common.SessionID
}

// SetDeadline implements net.Conn.SetDeadline.
func (c *Conn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)

	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn.SetReadDeadline.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	// Read deadline is fully managed by this layer.
	// Don't set read deadline to underlying connection.
	return nil
}

// SetWriteDeadline implements net.Conn.SetWriteDeadline.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	// Write deadline is also fully managed by this layer.
	return nil
}

func (c *Conn) acceptEarlyApplicationData(epoch, size uint64) (bool, error) {
	state, ok := c.state.(*dtlsstate.State13)
	if !ok || epoch != dtlsflight13.EpochEarlyData {
		return true, nil
	}
	if state.EarlyDataStatus != dtlsstate.EarlyDataAccepted || c.detached == nil {
		return false, nil
	}
	if size > uint64(state.EarlyDataLimit)-state.EarlyDataBytes {
		return false, dtlserrors.ErrInvalidPacketLength
	}
	state.EarlyDataBytes += size

	return true, nil
}

func (c *Conn) pushHandshake(data []byte, epoch uint64, sequence uint16, typ handshake.Type, isClient bool) error {
	common := dtlsstate.CommonState(c.state)
	if common.LocalVersion == protocol.Version1_3 && isClient == common.IsClient && epoch >= dtlsflight13.EpochApplication {
		return nil
	}

	return c.handshakeCache.PushBounded(data, epoch, sequence, typ, isClient)
}
