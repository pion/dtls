// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"context"
	"net"
	"testing"
	"time"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	extension13 "github.com/pion/dtls/v4/pkg/protocol/extension/dtls13"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/stretchr/testify/require"
)

func TestStateRejectsDTLS12EpochOverflow(t *testing.T) {
	for _, epoch := range []uint64{1 << 16, 1 << 32, ^uint64(0)} {
		for _, state := range []State{
			{handshakeComplete: true, localEpoch: epoch, CipherSuiteID: cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
			{handshakeComplete: true, remoteEpoch: epoch, CipherSuiteID: cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		} {
			_, err := state.MarshalBinary()
			require.ErrorIs(t, err, dtlserrors.ErrEpochOverflow)
			_, err = state.generateInternalState()
			require.ErrorIs(t, err, dtlserrors.ErrEpochOverflow)
		}
	}
}

func TestStatePreservesPeerSRTPMKI(t *testing.T) {
	state := State{CipherSuiteID: cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, srtpProtectionProfile: SRTP_AES128_CM_HMAC_SHA1_80, peerSRTPMKI: []byte{1, 2}}
	serialized, err := state.serialize()
	require.NoError(t, err)

	var restored State
	restored.deserialize(*serialized)
	serialized.PeerSRTPMKI[0] = 0xff
	require.Equal(t, []byte{1, 2}, restored.peerSRTPMKI)
}

func TestStatePreservesReturnRoutabilityCheck(t *testing.T) {
	state := State{
		CipherSuiteID: cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		rrcNegotiated: true,
	}
	serialized, err := state.serialize()
	require.NoError(t, err)

	var restored State
	restored.deserialize(*serialized)
	require.True(t, restored.rrcNegotiated)
}

func TestStateNegotiatedGroup(t *testing.T) {
	cert, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	psk := PSK{Identity: []byte("identity"), Key: []byte("0123456789abcdef")}
	clientPSK := WithPSK(func() ([]PSK, error) { return []PSK{psk}, nil }, nil)
	serverPSK := WithPSK(nil, func([][]byte) (*PSK, error) { return &psk, nil })

	for _, test := range []struct {
		name       string
		version    protocol.Version
		group      elliptic.Curve
		want       elliptic.Curve
		clientOpts []ClientOption
		serverOpts []ServerOption
	}{
		{
			"1.2", protocol.Version1_2, elliptic.P384, elliptic.P384,
			[]ClientOption{WithInsecureSkipVerify(true)},
			[]ServerOption{WithCertificates(cert)},
		},
		{
			"1.2/PSK", protocol.Version1_2, elliptic.P384, 0,
			[]ClientOption{clientPSK, WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256)},
			[]ServerOption{serverPSK, WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256)},
		},
		{
			"1.2/ECDHE_PSK", protocol.Version1_2, elliptic.P384, elliptic.P384,
			[]ClientOption{clientPSK, WithCipherSuites(cryptosuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256)},
			[]ServerOption{serverPSK, WithCipherSuites(cryptosuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256)},
		},
		{
			"1.3", protocol.Version1_3, elliptic.P384, elliptic.P384,
			[]ClientOption{WithInsecureSkipVerify(true)},
			[]ServerOption{WithCertificates(cert)},
		},
		{
			"1.3/X25519MLKEM768", protocol.Version1_3, elliptic.X25519MLKEM768, elliptic.X25519MLKEM768,
			[]ClientOption{WithInsecureSkipVerify(true)},
			[]ServerOption{WithCertificates(cert)},
		},
		{
			"1.3/PSK_KE", protocol.Version1_3, elliptic.P384, 0,
			[]ClientOption{clientPSK, WithClientHelloMessageHook(func(hello handshake.MessageClientHello) handshake.Message {
				for i, ext := range hello.Extensions {
					if ext.ExtensionType() == extension.TypePSKKeyExchangeModes {
						hello.Extensions[i] = &extension13.PSKKeyExchangeModes{Modes: []extension13.PSKKeyExchangeMode{extension13.PSKKE}}
					}
				}

				return &hello
			})},
			[]ServerOption{serverPSK},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			skipIfCurveDisabledInFIPS(t, test.group)
			client, err := DetachedClient(&net.UDPAddr{Port: 5555}, append(test.clientOpts,
				WithMinVersion(test.version), WithMaxVersion(test.version), WithEllipticCurves(elliptic.X25519, test.group),
			)...)
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			server, err := DetachedServer(&net.UDPAddr{Port: 4444}, append(test.serverOpts,
				WithMinVersion(test.version), WithMaxVersion(test.version), WithEllipticCurves(test.group),
			)...)
			require.NoError(t, err)
			t.Cleanup(func() { _ = server.Close() })

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, server.Start(ctx))
			require.NoError(t, client.Start(ctx))

			checkGroup := func(want elliptic.Curve) {
				t.Helper()
				for _, peer := range []*DetachedConn{client, server} {
					state, ok := peer.ConnectionState()
					require.True(t, ok)
					require.Equal(t, want, state.NegotiatedGroup())
				}
			}
			if test.version == protocol.Version1_3 {
				deliverFlight := func(from, to *DetachedConn) {
					t.Helper()
					event := from.NextEvent()
					require.Equal(t, DetachedWriteDatagrams, event.Kind)
					require.NotEmpty(t, event.Datagrams)
					for _, datagram := range event.Datagrams {
						require.NoError(t, to.HandleDatagram(datagram, nil))
					}
				}
				deliverFlight(client, server) // Initial ClientHello.
				deliverFlight(server, client) // HelloRetryRequest.
				checkGroup(0)
				deliverFlight(client, server) // Second ClientHello.
				deliverFlight(server, client) // ServerHello.
				checkGroup(test.want)
			}

			pumpEarlyDataPair(t, client, server)
			require.True(t, client.established.Load())
			require.True(t, server.established.Load())
			checkGroup(test.want)
		})
	}
}

func TestResume(t *testing.T) {
	for _, test := range []struct {
		name    string
		version protocol.Version
		suite   cryptosuite.ID
	}{
		{"DTLS12", protocol.Version1_2, cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{"DTLS13/AES128", protocol.Version1_3, cryptosuite.TLS_AES_128_GCM_SHA256},
		{"DTLS13/AES256", protocol.Version1_3, cryptosuite.TLS_AES_256_GCM_SHA384},
		{"DTLS13/ChaCha20", protocol.Version1_3, cryptosuite.TLS_CHACHA20_POLY1305_SHA256},
		{"DTLS13/AES128CCM", protocol.Version1_3, cryptosuite.TLS_AES_128_CCM_SHA256},
	} {
		for mode, binary := range map[string]bool{"State": false, "Binary": true} {
			t.Run(test.name+"/"+mode, func(t *testing.T) {
				skipIfCipherSuiteDisabledInFIPS(t, test.suite)
				cert, err := selfsign.GenerateSelfSigned()
				require.NoError(t, err)
				client, server := handshakePair(t, []ClientOption{
					WithInsecureSkipVerify(true), WithCipherSuites(test.suite),
					WithMinVersion(test.version), WithMaxVersion(test.version),
					WithConnectionID(func() []byte { return []byte("client") }, CIDPathMigrationReject),
					WithSRTPProtectionProfiles(SRTP_AES128_CM_HMAC_SHA1_80),
					WithSRTPMasterKeyIdentifier([]byte{1}),
				}, []ServerOption{
					WithCertificates(cert), WithCipherSuites(test.suite),
					WithMinVersion(test.version), WithMaxVersion(test.version),
					WithConnectionID(func() []byte { return []byte("server") }, CIDPathMigrationReject),
					WithSRTPProtectionProfiles(SRTP_AES128_CM_HMAC_SHA1_80),
					WithSRTPMasterKeyIdentifier([]byte{2}),
				})
				require.NoError(t, client.configErr)
				require.NoError(t, server.configErr)
				require.NoError(t, client.handshakeError)
				require.NoError(t, server.handshakeError)
				exchangeResumeData(t, client.conn, server.conn)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if test.version == protocol.Version1_3 {
					// Exercise independent read/write epochs and retain an older key.
					require.NoError(t, client.conn.UpdateKeys(ctx, KeyUpdateOptions{}))
					exchangeResumeData(t, client.conn, server.conn)
				}
				inspection, ok := client.conn.ConnectionState()
				require.True(t, ok)
				_, err = Resume(&inspection, nil, nil)
				require.ErrorIs(t, err, dtlserrors.ErrInvalidExportedState)
				data, err := inspection.MarshalBinary()
				require.NoError(t, err)
				require.NoError(t, inspection.UnmarshalBinary(data))
				_, err = Resume(&inspection, nil, nil)
				require.ErrorIs(t, err, dtlserrors.ErrInvalidExportedState)
				exchangeResumeData(t, client.conn, server.conn)
				clientState, err := client.conn.ExportState()
				require.NoError(t, err)
				serverState, err := server.conn.ExportState()
				require.NoError(t, err)
				for _, state := range []*State{&clientState, &serverState} {
					data, marshalErr := state.MarshalBinary()
					require.NoError(t, marshalErr)
					if binary {
						*state = State{}
						require.NoError(t, state.UnmarshalBinary(data))
					}
				}
				require.NoError(t, client.conn.Close())
				require.NoError(t, server.conn.Close())
				_, err = client.conn.Write([]byte("after export"))
				require.ErrorIs(t, err, ErrConnClosed)
				require.Equal(t, clientState.sequenceNumber, dtlsstate.CommonState(client.conn.state).NextLocalSequenceNumber(clientState.localEpoch))
				_, err = client.conn.ExportState()
				require.ErrorIs(t, err, dtlserrors.ErrInvalidExportedState)
				exported, err := clientState.ExportKeyingMaterial("resume-test", nil, 32)
				require.NoError(t, err)
				ca, cb := packetPipe()
				t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })
				resumedClient, err := Resume(&clientState, ca, ca.RemoteAddr())
				require.NoError(t, err)
				t.Cleanup(func() { _ = resumedClient.Close() })
				_, err = Resume(&clientState, ca, ca.RemoteAddr())
				require.ErrorIs(t, err, dtlserrors.ErrInvalidExportedState)
				_, err = clientState.MarshalBinary()
				require.ErrorIs(t, err, dtlserrors.ErrInvalidExportedState)
				resumedServer, err := Resume(&serverState, cb, cb.RemoteAddr())
				require.NoError(t, err)
				t.Cleanup(func() { _ = resumedServer.Close() })
				// Each endpoint must restore without waiting for a new handshake.
				require.NoError(t, resumedClient.HandshakeContext(ctx))
				require.NoError(t, resumedServer.HandshakeContext(ctx))
				restored, ok := resumedClient.ConnectionState()
				require.True(t, ok)
				require.Equal(t, test.version, restored.NegotiatedVersion())
				require.NotZero(t, inspection.NegotiatedGroup())
				require.Equal(t, inspection.NegotiatedGroup(), restored.NegotiatedGroup())
				actual, err := restored.ExportKeyingMaterial("resume-test", nil, 32)
				require.NoError(t, err)
				require.Equal(t, exported, actual)
				if test.version == protocol.Version1_3 {
					state, is13 := resumedServer.state.(*dtlsstate.State13)
					require.True(t, is13)
					for epoch, cutoff := range state.ReplayCutoff {
						_, accepted := resumedServer.replayMarker(epoch, cutoff, ^uint64(0))
						require.False(t, accepted, "previously received records must remain rejected")
					}
				}
				exchangeResumeData(t, resumedClient, resumedServer)
				if test.version == protocol.Version1_3 {
					require.NoError(t, resumedServer.UpdateKeys(ctx, KeyUpdateOptions{}))
					require.NoError(t, resumedClient.UpdateKeys(ctx, KeyUpdateOptions{}))
					exchangeResumeData(t, resumedClient, resumedServer)
				}
			})
		}
	}
}

func exchangeResumeData(t *testing.T, client, server *Conn) {
	t.Helper()
	for _, pair := range [][2]*Conn{{client, server}, {server, client}} {
		require.NoError(t, pair[0].SetWriteDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, pair[1].SetReadDeadline(time.Now().Add(5*time.Second)))
		written := make(chan error, 1)
		go func() { _, err := pair[0].Write([]byte("resumed data")); written <- err }()
		buffer := make([]byte, 100)
		n, err := pair[1].Read(buffer)
		require.NoError(t, err)
		require.Equal(t, "resumed data", string(buffer[:n]))
		require.NoError(t, <-written)
	}
}
