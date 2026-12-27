// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtls

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"sync/atomic"
	"testing"
	"time"

	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	"github.com/pion/dtls/v4/internal/ech"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsnet "github.com/pion/dtls/v4/internal/net"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/crypto/signaturehash"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	handshake12 "github.com/pion/dtls/v4/pkg/protocol/handshake/dtls12"
	handshake13 "github.com/pion/dtls/v4/pkg/protocol/handshake/dtls13"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func skipIfCipherSuiteDisabledInFIPS(t *testing.T, id cryptosuite.ID) {
	t.Helper()
	if fips140.Enabled() && !cipherSuiteFIPSApproved(id) {
		t.Skipf("cipher suite %s is disabled in FIPS 140-3 mode", id)
	}
}

func skipIfCurveDisabledInFIPS(t *testing.T, curve elliptic.Curve) {
	t.Helper()
	if fips140.Enabled() && len(filterFIPSCurves([]elliptic.Curve{curve})) == 0 {
		t.Skipf("elliptic curve %s is disabled in FIPS 140-3 mode", curve)
	}
}

func newOptionsClient(t *testing.T, opts ...ClientOption) (*Conn, error) {
	t.Helper()

	ca, cb := packetPipe()
	t.Cleanup(func() {
		_ = ca.Close()
		_ = cb.Close()
	})

	client, err := Client(ca, ca.RemoteAddr(), opts...)
	if err == nil {
		t.Cleanup(func() {
			_ = client.Close()
		})
	}

	return client, err
}

func newOptionsServer(t *testing.T, opts ...ServerOption) (*Conn, error) {
	t.Helper()

	ca, cb := packetPipe()
	t.Cleanup(func() {
		_ = ca.Close()
		_ = cb.Close()
	})

	server, err := Server(ca, ca.RemoteAddr(), opts...)
	if err == nil {
		t.Cleanup(func() {
			_ = server.Close()
		})
	}

	return server, err
}

func clientOptionsError(t *testing.T, opts ...ClientOption) error {
	t.Helper()

	_, err := newOptionsClient(t, opts...)

	return err
}

func serverOptionsError(t *testing.T, opts ...ServerOption) error {
	t.Helper()

	_, err := newOptionsServer(t, opts...)

	return err
}

func testSharedOptionErrors(t *testing.T, tests map[string]struct {
	option Option
	want   error
},
) {
	t.Helper()
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, clientOptionsError(t, test.option), test.want)
			require.ErrorIs(t, serverOptionsError(t, test.option), test.want)
		})
	}
}

func newSharedOptionsConn(t *testing.T, server bool, opts ...Option) (*Conn, error) {
	t.Helper()
	if server {
		serverOpts := make([]ServerOption, len(opts))
		for i := range opts {
			serverOpts[i] = opts[i]
		}

		return newOptionsServer(t, serverOpts...)
	}
	clientOpts := make([]ClientOption, len(opts))
	for i := range opts {
		clientOpts[i] = opts[i]
	}

	return newOptionsClient(t, clientOpts...)
}

// TestEmptySliceOptionsReturnError verifies that functional options return errors
// for explicitly empty slices.
func TestEmptySliceOptionsReturnError(t *testing.T) {
	testSharedOptionErrors(t, map[string]struct {
		option Option
		want   error
	}{
		"EmptyCertificates":           {WithCertificates(), dtlserrors.ErrEmptyCertificates},
		"EmptyCipherSuites":           {WithCipherSuites(), dtlserrors.ErrEmptyCipherSuites},
		"EmptySignatureSchemes":       {WithSignatureSchemes(), dtlserrors.ErrEmptySignatureSchemes},
		"EmptySRTPProtectionProfiles": {WithSRTPProtectionProfiles(), dtlserrors.ErrEmptySRTPProtectionProfiles},
		"EmptySupportedProtocols":     {WithSupportedProtocols(), dtlserrors.ErrEmptySupportedProtocols},
		"EmptyEllipticCurves":         {WithEllipticCurves(), dtlserrors.ErrEmptyEllipticCurves},
	})
}

// TestNilCallbackOptionsReturnError verifies that functional options return errors
// for nil callbacks.
func TestNilCallbackOptionsReturnError(t *testing.T) {
	testSharedOptionErrors(t, map[string]struct {
		option Option
		want   error
	}{
		"NilCustomCipherSuites":        {WithCustomCipherSuites(nil), dtlserrors.ErrNilCustomCipherSuites},
		"NilVerifyPeerCertificate":     {WithVerifyPeerCertificate(nil), dtlserrors.ErrNilVerifyPeerCertificate},
		"NilVerifyConnection":          {WithVerifyConnection(nil), dtlserrors.ErrNilVerifyConnection},
		"NilGetClientCertificate":      {WithGetClientCertificate(nil), dtlserrors.ErrNilGetClientCertificate},
		"InvalidConnectionID":          {WithConnectionID(nil, CIDPathMigrationReject), dtlserrors.ErrNilConnectionIDGenerator},
		"NilPaddingLengthGenerator":    {WithPaddingLengthGenerator(nil), dtlserrors.ErrNilPaddingLengthGenerator},
		"NilHelloRandomBytesGenerator": {WithHelloRandomBytesGenerator(nil), dtlserrors.ErrNilHelloRandomBytesGenerator},
		"NilClientHelloMessageHook":    {WithClientHelloMessageHook(nil), dtlserrors.ErrNilClientHelloMessageHook},
	})
}

func TestWithConnectionID(t *testing.T) {
	for name, test := range map[string]struct {
		policy    CIDPathMigrationPolicy
		enableRRC bool
	}{
		"Reject": {policy: CIDPathMigrationReject},
		"Unsafe": {policy: CIDPathMigrationUnsafe},
		"RRC":    {policy: CIDPathMigrationRRC, enableRRC: true},
	} {
		t.Run(name, func(t *testing.T) {
			expectedCID := []byte{0x01, 0x02}
			cfg, err := buildConfig(WithConnectionID(
				func() []byte { return expectedCID },
				test.policy,
			))
			require.NoError(t, err)
			assert.Equal(t, expectedCID, cfg.ConnectionIDGenerator())
			assert.Equal(t, len(expectedCID), cfg.ReceiveCIDLength)
			assert.Equal(t, test.policy, cfg.CIDPathMigrationPolicy)

			values, err := newConnConfigValues(cfg)
			require.NoError(t, err)
			assert.Equal(t, test.policy, values.cidPathMigrationPolicy)
			handshakeConfig := newHandshakeConfig(cfg, values, nil)
			assert.Equal(t, test.enableRRC, handshakeConfig.EnableRRC)
			assert.Equal(t, len(expectedCID), handshakeConfig.ReceiveCIDLength)
		})
	}

	cfg, err := buildConfig()
	require.NoError(t, err)
	assert.Equal(t, CIDPathMigrationReject, cfg.CIDPathMigrationPolicy)
}

func TestConnectionIDLengthMismatch(t *testing.T) {
	for name, returnedCID := range map[string][]byte{
		"TooShort": {0x01},
		"TooLong":  {0x01, 0x02, 0x03},
	} {
		t.Run(name, func(t *testing.T) {
			generated := []byte{0x01, 0x02}
			mismatchConfig, configErr := buildConfig(WithConnectionID(func() []byte { return generated }, CIDPathMigrationReject))
			require.NoError(t, configErr)
			generated = returnedCID
			mismatched, issueErr := newHandshakeConfig(mismatchConfig, connConfigValues{}, nil).GenerateConnectionID()
			require.ErrorIs(t, issueErr, dtlserrors.ErrInvalidConnectionIDLength)
			assert.Nil(t, mismatched)
		})
	}
}

func TestConnectionIDLengthBounds(t *testing.T) {
	for _, length := range []int{0, 255} {
		cfg, err := buildConfig(WithConnectionID(func() []byte { return make([]byte, length) }, CIDPathMigrationReject))
		require.NoError(t, err)
		cid, err := newHandshakeConfig(cfg, connConfigValues{}, nil).GenerateConnectionID()
		require.NoError(t, err)
		assert.Len(t, cid, length)
	}
}

func TestPacketListenerOptionsReuseInferredConnectionIDLength(t *testing.T) {
	calls := 0
	cfg, err := buildServerConfig(WithConnectionID(func() []byte {
		calls++

		return []byte{0x01, 0x02, 0x03, 0x04}
	}, CIDPathMigrationReject))
	require.NoError(t, err)

	assert.Equal(t, 1, calls)
	assert.Equal(t, 4, cfg.ReceiveCIDLength)
	_ = packetListenerOptions(cfg)
	assert.Equal(t, 1, calls)
}

// TestServerOnlyNilCallbackOptionsReturnError verifies server-only options
// return errors for nil callbacks.
func TestServerOnlyNilCallbackOptionsReturnError(t *testing.T) {
	tests := map[string]struct {
		option ServerOption
		want   error
	}{
		"NilGetCertificate":                {WithGetCertificate(nil), dtlserrors.ErrNilGetCertificate},
		"NilServerHelloMessageHook":        {WithServerHelloMessageHook(nil), dtlserrors.ErrNilServerHelloMessageHook},
		"NilCertificateRequestMessageHook": {WithCertificateRequestMessageHook(nil), dtlserrors.ErrNilCertificateRequestMessageHook},
		"NilOnConnectionAttempt":           {WithOnConnectionAttempt(nil), dtlserrors.ErrNilOnConnectionAttempt},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, serverOptionsError(t, test.option), test.want)
		})
	}
}

// TestInvalidNumericOptionsReturnError verifies that invalid numeric values
// return appropriate errors.
func TestInvalidNumericOptionsReturnError(t *testing.T) {
	tests := map[string]struct {
		options []Option
		want    error
	}{
		"InvalidFlightInterval": {[]Option{WithFlightInterval(0), WithFlightInterval(-time.Second)}, dtlserrors.ErrInvalidFlightInterval},
		"InvalidConnectionIDLength": {[]Option{
			WithConnectionID(RandomCIDGenerator(256), CIDPathMigrationReject),
		}, dtlserrors.ErrInvalidConnectionIDLength},
		"InvalidMTU": {[]Option{
			WithMTU(-1),
			WithMTU(0),
			WithMTU(dtlsnet.MaxInboundDatagramSize + 1),
			WithMTU(1 << 20),
		}, dtlserrors.ErrInvalidMTU},
		"InvalidReplayProtectionWindow": {[]Option{WithReplayProtectionWindow(-1)}, dtlserrors.ErrInvalidReplayProtectionWindow},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			for _, option := range test.options {
				require.ErrorIs(t, clientOptionsError(t, option), test.want)
			}
			require.ErrorIs(t, serverOptionsError(t, test.options[0]), test.want)
		})
	}

	t.Run("InvalidClientAuthType", func(t *testing.T) {
		for _, value := range []ClientAuthType{-1, 100} {
			require.ErrorIs(t, serverOptionsError(t, WithClientAuth(value)), dtlserrors.ErrInvalidClientAuthType)
		}
	})

	t.Run("InvalidExtendedMasterSecretType", func(t *testing.T) {
		require.ErrorIs(t, clientOptionsError(t, WithExtendedMasterSecret(-1)), dtlserrors.ErrInvalidExtendedMasterSecretType)
		require.ErrorIs(t, serverOptionsError(t, WithExtendedMasterSecret(100)), dtlserrors.ErrInvalidExtendedMasterSecretType)
	})

	t.Run("InvalidVersions", func(t *testing.T) {
		for _, option := range []ClientOption{WithMinVersion(0), WithMaxVersion(0)} {
			require.ErrorIs(t, clientOptionsError(t, option), dtlserrors.ErrUnsupportedProtocolVersion)
		}
	})
}

func TestBoundedNumericOptionValues(t *testing.T) {
	tests := map[string]struct {
		option Option
		check  func(*dtlsConfig)
	}{
		"MinimumMTU": {WithMTU(minMTU), func(config *dtlsConfig) {
			require.Equal(t, minMTU, config.MTU)
		}},
		"MaximumMTU": {WithMTU(dtlsnet.MaxInboundDatagramSize), func(config *dtlsConfig) {
			require.Equal(t, dtlsnet.MaxInboundDatagramSize, config.MTU)
		}},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			config, err := buildConfig(test.option)
			require.NoError(t, err)
			test.check(config)
		})
	}
}

func TestX25519MLKEM768RequiresDTLS13(t *testing.T) {
	max12 := []Option{WithMaxVersion(protocol.Version1_2), WithEllipticCurves(elliptic.X25519MLKEM768)}
	max13 := []Option{WithMaxVersion(protocol.Version1_3), WithEllipticCurves(elliptic.X25519MLKEM768)}
	exact13 := []Option{WithMinVersion(protocol.Version1_3), WithMaxVersion(protocol.Version1_3), WithEllipticCurves(elliptic.X25519MLKEM768)}
	for _, test := range []struct {
		name        string
		server      bool
		opts        []Option
		wantErr     error
		checkBounds bool
	}{
		{"DTLS12OnlyClient", false, max12, dtlserrors.ErrUnsupportedEllipticCurveVersion, false},
		{"DTLS12OnlyServer", true, max12, dtlserrors.ErrUnsupportedEllipticCurveVersion, false},
		{"DualStackMLKEMOnlyClient", false, max13, nil, true},
		{"DualStackMLKEMOnlyServer", true, max13, nil, true},
		{"DTLS13OnlyClient", false, exact13, nil, false},
		{"DTLS13OnlyServer", true, exact13, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn, err := newSharedOptionsConn(t, test.server, test.opts...)
			require.ErrorIs(t, err, test.wantErr)
			if test.checkBounds {
				require.Equal(t, protocol.Version1_3, conn.handshakeConfig.MinVersion)
				require.Equal(t, protocol.Version1_3, conn.handshakeConfig.MaxVersion)
			}
		})
	}
	t.Run("DualStackWithClassicalFallback", func(t *testing.T) {
		opts := []Option{WithMaxVersion(protocol.Version1_3), WithEllipticCurves(elliptic.X25519MLKEM768, elliptic.X25519)}
		for _, server := range []bool{false, true} {
			_, err := newSharedOptionsConn(t, server, opts...)
			require.NoError(t, err)
		}
	})
}

func TestSelectedCipherSuitesConstrainProtocolVersion(t *testing.T) {
	t.Run("DTLS13SuitesSelectDTLS13", func(t *testing.T) {
		client, err := newOptionsClient(t, WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256))
		require.NoError(t, err)
		require.Equal(t, protocol.Version1_3, client.handshakeConfig.MinVersion)
		require.Equal(t, protocol.Version1_3, client.handshakeConfig.MaxVersion)
	})

	t.Run("DTLS12SuitesSelectDTLS12", func(t *testing.T) {
		client, err := newOptionsClient(t, WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
		require.NoError(t, err)
		require.Equal(t, protocol.Version1_2, client.handshakeConfig.MinVersion)
		require.Equal(t, protocol.Version1_2, client.handshakeConfig.MaxVersion)
	})

	t.Run("DTLS12SuitesAndDTLS13CurvesAreRejected", func(t *testing.T) {
		err := clientOptionsError(t, WithMaxVersion(protocol.Version1_3), WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithEllipticCurves(elliptic.X25519MLKEM768))
		require.ErrorIs(t, err, dtlserrors.ErrNoCommonProtocolVersion)
	})

	t.Run("DTLS12SuitesWithExactDTLS13AreRejected", func(t *testing.T) {
		err := clientOptionsError(t, WithMinVersion(protocol.Version1_3), WithMaxVersion(protocol.Version1_3), WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
		require.Error(t, err)
	})
}

func TestDefaultsAreApplied(t *testing.T) {
	for _, server := range []bool{false, true} {
		conn, err := newSharedOptionsConn(t, server)
		require.NoError(t, err)
		require.Equal(t, protocol.Version1_2, conn.handshakeConfig.MinVersion)
		require.Equal(t, protocol.Version1_3, conn.handshakeConfig.MaxVersion)
		require.Equal(t, dtlsconfig.ExtendedMasterSecretType(RequestExtendedMasterSecret), conn.handshakeConfig.ExtendedMasterSecret)
		require.Equal(t, time.Second, conn.handshakeConfig.InitialRetransmitInterval)
		require.Equal(t, defaultMTU, conn.maximumTransmissionUnit)
		require.Equal(t, uint(defaultReplayProtectionWindow), conn.replayProtectionWindow)
	}
}

// TestOptionsOverrideDefaults verifies that options override defaults.
func TestOptionsOverrideDefaults(t *testing.T) {
	t.Run("ClientOptionsOverrideDefaults", func(t *testing.T) {
		client, err := newOptionsClient(t, WithExtendedMasterSecret(RequireExtendedMasterSecret), WithFlightInterval(2*time.Second), WithMTU(1500), WithReplayProtectionWindow(128))
		require.NoError(t, err)

		config := client.handshakeConfig
		require.Equal(t, dtlsconfig.ExtendedMasterSecretType(RequireExtendedMasterSecret), config.ExtendedMasterSecret)
		require.Equal(t, 2*time.Second, config.InitialRetransmitInterval)
		require.Equal(t, 1500, client.maximumTransmissionUnit)
		require.Equal(t, uint(128), client.replayProtectionWindow)
	})

	t.Run("ServerOptionsOverrideDefaults", func(t *testing.T) {
		server, err := newOptionsServer(t, WithExtendedMasterSecret(DisableExtendedMasterSecret), WithFlightInterval(3*time.Second), WithMTU(1400), WithReplayProtectionWindow(256), WithClientAuth(RequireAndVerifyClientCert))
		require.NoError(t, err)

		config := server.handshakeConfig
		require.Equal(t, dtlsconfig.ExtendedMasterSecretType(DisableExtendedMasterSecret), config.ExtendedMasterSecret)
		require.Equal(t, 3*time.Second, config.InitialRetransmitInterval)
		require.Equal(t, 1400, server.maximumTransmissionUnit)
		require.Equal(t, uint(256), server.replayProtectionWindow)
		require.Equal(t, dtlsconfig.ClientAuthType(RequireAndVerifyClientCert), config.ClientAuth)
	})
}

// TestOptionImmutability verifies that modifying slices after passing them to options
// does not affect the built config.
func TestOptionImmutability(t *testing.T) {
	cert, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	certs := []tls.Certificate{cert}
	suites := []cryptosuite.ID{cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	schemes := []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}
	profiles := []SRTPProtectionProfile{SRTP_AES128_CM_HMAC_SHA1_80}
	protocols := []string{"h2", "http/1.1"}
	curves := []elliptic.Curve{elliptic.P256}
	identifier := []byte{0x01, 0x02, 0x03}
	expectedScheme, err := signaturehash.ParseSignatureSchemes(schemes, false)
	require.NoError(t, err)
	tests := map[string]struct {
		opts   []ClientOption
		mutate func()
		got    func(*Conn) any
		want   any
	}{
		"certificates":            {[]ClientOption{WithCertificates(certs...)}, func() { _ = append(certs, cert) }, func(c *Conn) any { return len(c.handshakeConfig.LocalCertificates) }, 1},
		"cipherSuites":            {[]ClientOption{WithCipherSuites(suites...)}, func() { suites[0] = cryptosuite.TLS_PSK_WITH_AES_128_CCM_8 }, func(c *Conn) any { return c.handshakeConfig.LocalCipherSuites[0].ID() }, suites[0]},
		"signatureSchemes":        {[]ClientOption{WithSignatureSchemes(schemes...)}, func() { schemes[0] = tls.ECDSAWithP384AndSHA384 }, func(c *Conn) any { return c.handshakeConfig.LocalSignatureSchemes[0] }, expectedScheme[0]},
		"srtpProtectionProfiles":  {[]ClientOption{WithSRTPProtectionProfiles(profiles...)}, func() { profiles[0] = SRTP_AES128_CM_HMAC_SHA1_32 }, func(c *Conn) any { return c.handshakeConfig.LocalSRTPProtectionProfiles[0] }, profiles[0]},
		"SupportedProtocols":      {[]ClientOption{WithSupportedProtocols(protocols...)}, func() { protocols[0] = "grpc" }, func(c *Conn) any { return c.handshakeConfig.SupportedProtocols }, []string{"h2", "http/1.1"}},
		"EllipticCurves":          {[]ClientOption{WithEllipticCurves(curves...)}, func() { curves[0] = elliptic.P384 }, func(c *Conn) any { return c.handshakeConfig.EllipticCurves[0] }, curves[0]},
		"srtpMasterKeyIdentifier": {[]ClientOption{WithSRTPMasterKeyIdentifier(identifier)}, func() { identifier[0] = 0xFF }, func(c *Conn) any { return c.handshakeConfig.LocalSRTPMasterKeyIdentifier }, []byte{0x01, 0x02, 0x03}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client, err := newOptionsClient(t, test.opts...)
			require.NoError(t, err)
			test.mutate()
			require.Equal(t, test.want, test.got(client))
		})
	}
}

func TestOptionConfiguration(t *testing.T) {
	cert, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	dsaPrivateKey := &dsa.PrivateKey{}
	require.NoError(t, dsa.GenerateParameters(&dsaPrivateKey.Parameters, rand.Reader, dsa.L1024N160))
	require.NoError(t, dsa.GenerateKey(dsaPrivateKey, rand.Reader))
	rsaPrivateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	cases := map[string]struct {
		clientOpts []ClientOption
		serverOpts []ServerOption
		resumeOpts []Option
		isClient   bool
		wantAnyErr bool
		expErr     error
	}{
		"resumed PSK client": {isClient: true, resumeOpts: []Option{
			WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256),
			WithPSK(func() ([]PSK, error) {
				return []PSK{{Identity: []byte("client"), Key: []byte("key")}}, nil
			}, nil),
		}},
		"resumed PSK server": {resumeOpts: []Option{
			WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256),
			WithPSK(nil, func(identities [][]byte) (*PSK, error) {
				return &PSK{Identity: identities[0], Key: []byte("key")}, nil
			}),
		}},
		"psk and Certificate, valid cipher suites": {serverOpts: []ServerOption{WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256, cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithPSK(nil, func(identities [][]byte) (*PSK, error) {
			return &PSK{Identity: identities[0], Key: []byte("key")}, nil
		}), WithCertificates(cert)}},
		"psk and Certificate, no psk cipher suite": {serverOpts: []ServerOption{WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithPSK(nil, func(identities [][]byte) (*PSK, error) {
			return &PSK{Identity: identities[0], Key: []byte("key")}, nil
		}), WithCertificates(cert)}, expErr: dtlserrors.ErrNoAvailablePSKCipherSuite},
		"psk and Certificate, no non-psk cipher suite": {serverOpts: []ServerOption{WithCipherSuites(cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256), WithPSK(nil, func(identities [][]byte) (*PSK, error) {
			return &PSK{Identity: identities[0], Key: []byte("key")}, nil
		}), WithCertificates(cert)}, expErr: dtlserrors.ErrNoAvailableCertificateCipherSuite},
		"Invalid private key":            {clientOpts: []ClientOption{WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithCertificates(tls.Certificate{Certificate: cert.Certificate, PrivateKey: dsaPrivateKey})}, expErr: dtlserrors.ErrInvalidPrivateKey},
		"PrivateKey without Certificate": {clientOpts: []ClientOption{WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithCertificates(tls.Certificate{PrivateKey: cert.PrivateKey})}, expErr: dtlserrors.ErrInvalidCertificate},
		"Invalid cipher suites": {
			clientOpts: []ClientOption{WithCipherSuites(0x0000)},
			wantAnyErr: true,
		},
		"Valid configuration": {clientOpts: []ClientOption{WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), WithCertificates(cert, tls.Certificate{Certificate: cert.Certificate, PrivateKey: rsaPrivateKey})}},
		"Valid configuration with get certificate": {
			serverOpts: []ServerOption{
				WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
				WithGetCertificate(func(*ClientHelloInfo) (*tls.Certificate, error) {
					return &tls.Certificate{Certificate: cert.Certificate, PrivateKey: rsaPrivateKey}, nil
				}),
			},
		},
		"Valid configuration with get client certificate": {
			clientOpts: []ClientOption{
				WithCipherSuites(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
				WithGetClientCertificate(func(*CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{Certificate: cert.Certificate, PrivateKey: rsaPrivateKey}, nil
				}),
			},
		},
	}

	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			var err error
			switch {
			case testCase.resumeOpts != nil:
				ca, cb := packetPipe()
				t.Cleanup(func() {
					_ = ca.Close()
					_ = cb.Close()
				})
				state := &State{
					resumeToken: new(atomic.Bool),
					isClient:    testCase.isClient, version: protocol.Version1_2,
					CipherSuiteID: cryptosuite.TLS_PSK_WITH_AES_128_GCM_SHA256,
					masterSecret:  make([]byte, 48), localEpoch: 1, remoteEpoch: 1, handshakeComplete: true,
				}
				var conn *Conn
				conn, err = Resume(state, ca, ca.RemoteAddr(), testCase.resumeOpts...)
				if err == nil {
					t.Cleanup(func() { _ = conn.Close() })
					assert.Equal(t, testCase.isClient, conn.handshakeConfig.GetPSKs != nil)
					assert.Equal(t, !testCase.isClient, conn.handshakeConfig.SelectPSK != nil)
				}
			case testCase.clientOpts != nil:
				err = clientOptionsError(t, testCase.clientOpts...)
			default:
				err = serverOptionsError(t, testCase.serverOpts...)
			}
			switch {
			case testCase.wantAnyErr:
				assert.Error(t, err, "option validation expected an error")
			case testCase.expErr == nil:
				assert.NoError(t, err)
			default:
				assert.ErrorIs(t, err, testCase.expErr)
			}
		})
	}
}

func testECHKey(t *testing.T) ([]byte, EncryptedClientHelloKey) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	list, err := hex.DecodeString("0045fe0d0041590020002092a01233db2218518ccbbbbc24df20686af417b37388de6460e94011974777090004000100010012636c6f7564666c6172652d6563682e636f6d0000")
	require.NoError(t, err)
	copy(list[11:43], key.PublicKey().Bytes())

	return list, EncryptedClientHelloKey{Config: bytes.Clone(list[2:]), PrivateKey: key.Bytes(), SendAsRetry: true}
}

func TestECHOptions(t *testing.T) {
	list, key := testECHKey(t)
	clientOption := WithECH(WithECHConfigList(list))
	serverOption := WithECH(WithECHKeys([]EncryptedClientHelloKey{key}))
	clear(list)
	clear(key.Config)
	clear(key.PrivateKey)
	client, err := buildClientConfig(clientOption)
	if !ech.Available() {
		require.ErrorIs(t, err, ech.ErrToolchain)
		_, err = buildServerConfig(serverOption)
		require.ErrorIs(t, err, ech.ErrToolchain)

		return
	}
	require.NoError(t, err)
	server, err := buildServerConfig(serverOption)
	require.NoError(t, err)
	require.NotEqual(t, list, client.echConfigList)
	require.NotEqual(t, key.Config, server.echKeys[0].Config)
	require.NotEqual(t, key.PrivateKey, server.echKeys[0].PrivateKey)
	conn, err := newOptionsClient(t, clientOption)
	require.NoError(t, err)
	require.Equal(t, protocol.Version1_3, conn.handshakeConfig.MinVersion)
	require.Equal(t, protocol.Version1_3, conn.handshakeConfig.MaxVersion)
	require.Equal(t, client.echConfigList, conn.handshakeConfig.ECHConfigList)
	conn, err = newOptionsClient(t, clientOption, WithMinVersion(protocol.Version1_2))
	require.NoError(t, err)
	require.ErrorIs(t, conn.Handshake(), dtlserrors.ErrUnsupportedProtocolVersion)
	conn, err = newOptionsClient(t, clientOption, WithMinVersion(protocol.Version1_2), WithCipherSuites(cryptosuite.TLS_AES_128_GCM_SHA256))
	require.NoError(t, err)
	require.ErrorIs(t, conn.Handshake(), dtlserrors.ErrUnsupportedProtocolVersion)
	conn, err = newOptionsClient(t, WithECH(WithECHConfigList([]byte{0, 4, 0xfe, 0x0d, 0, 0})))
	require.NoError(t, err)
	require.Error(t, conn.Handshake())
}

func TestECHOptionRoles(t *testing.T) {
	if !ech.Available() {
		t.Skip("HPKE requires Go 1.26")
	}
	list, key := testECHKey(t)
	options := WithECH(WithECHConfigList(list), WithECHKeys([]EncryptedClientHelloKey{key}),
		WithECHRejectionVerify(func(*State) error { return nil }),
		WithECHGetKeys(func(*ClientHelloInfo) ([]EncryptedClientHelloKey, error) {
			return []EncryptedClientHelloKey{key}, nil
		}))
	client, err := buildClientConfig(options)
	require.NoError(t, err)
	require.Nil(t, client.echKeys)
	require.Nil(t, client.getECHKeys)
	server, err := buildServerConfig(options)
	require.NoError(t, err)
	require.Nil(t, server.echConfigList)
	require.Nil(t, server.echRejectionVerify)
	_, err = buildServerConfig(WithECH(WithECHConfigList([]byte{1})))
	require.NoError(t, err)
	_, err = buildClientConfig(WithECH(WithECHKeys([]EncryptedClientHelloKey{{Config: []byte{1}}})))
	require.NoError(t, err)
	client, err = buildClientConfig(WithECH(WithECHConfigList(nil), WithECHRejectionVerify(nil)))
	require.NoError(t, err)
	require.Nil(t, client.echConfigList)
	server, err = buildServerConfig(options, WithECH(WithECHGetKeys(nil)))
	require.NoError(t, err)
	require.Nil(t, server.getECHKeys)
	require.Equal(t, key.Config, server.echKeys[0].Config)
}

func TestDefaultEllipticCurves(t *testing.T) {
	client, err := buildClientConfig()
	require.NoError(t, err)
	assert.Equal(t, defaultClientCurves, defaultEllipticCurves(client))
	assert.Equal(t, []elliptic.Curve{
		elliptic.P384,
		elliptic.X25519MLKEM768,
		elliptic.X25519,
		elliptic.P256,
	}, defaultEllipticCurves(client))

	earlyDataClient, err := buildClientConfig(WithSessionStore(&earlyDataTestStore{}, WithMaxEarlyDataSize(32)))
	require.NoError(t, err)
	assert.Equal(t, defaultCurves, defaultEllipticCurves(earlyDataClient))
	assert.Equal(t, []elliptic.Curve{
		elliptic.X25519MLKEM768,
		elliptic.P384,
		elliptic.X25519,
		elliptic.P256,
	}, defaultEllipticCurves(earlyDataClient))

	server, err := buildServerConfig()
	require.NoError(t, err)
	assert.Equal(t, defaultCurves, defaultEllipticCurves(server))
	assert.Equal(t, []elliptic.Curve{
		elliptic.X25519MLKEM768,
		elliptic.P384,
		elliptic.X25519,
		elliptic.P256,
	}, defaultEllipticCurves(server))
}

func TestCertificateRequestMessageHook(t *testing.T) {
	certificate, err := selfsign.GenerateSelfSigned()
	require.NoError(t, err)
	for _, test := range []struct {
		name    string
		version protocol.Version
	}{
		{"DTLS12", protocol.Version1_2},
		{"DTLS13", protocol.Version1_3},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			option := WithCertificateRequestMessageHook(func(request handshake.Message) handshake.Message {
				switch request.(type) {
				case *handshake12.MessageCertificateRequest:
					assert.Equal(t, protocol.Version1_2, test.version)
				case *handshake13.MessageCertificateRequest:
					assert.Equal(t, protocol.Version1_3, test.version)
				default:
					assert.Failf(t, "unexpected certificate request type", "%T", request)
				}
				calls.Add(1)

				return request
			})
			client, server := handshakePair(t, []ClientOption{
				WithInsecureSkipVerify(true), WithMinVersion(test.version), WithMaxVersion(test.version),
			}, []ServerOption{
				WithCertificates(certificate), WithMinVersion(test.version), WithMaxVersion(test.version),
				WithClientAuth(RequestClientCert), option,
			})
			require.NoError(t, client.handshakeError)
			require.NoError(t, server.handshakeError)
			assert.EqualValues(t, 1, calls.Load())
		})
	}
}
