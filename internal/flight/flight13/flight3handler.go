// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package flight13

import (
	"bytes"
	"context"
	"errors"
	"slices"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsflight "github.com/pion/dtls/v4/internal/flight"
	"github.com/pion/dtls/v4/internal/negotiation"
	dtlsstate "github.com/pion/dtls/v4/internal/state"
	"github.com/pion/dtls/v4/internal/util"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/crypto/prf"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	extension13 "github.com/pion/dtls/v4/pkg/protocol/extension/dtls13"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	handshake13 "github.com/pion/dtls/v4/pkg/protocol/handshake/dtls13"
)

func flight3Parse(ctx context.Context, conn dtlsflight.Conn, flightCtx *handshakeContext) (Flight, *alert.Alert, error) {
	nextHandshakeSequence := flightCtx.state.HandshakeRecvSequence
	if flightCtx.state.RemoteEpoch() < EpochHandshake {
		pull := flight3PullServerHello(flightCtx)
		if !pull.ready {
			return 0, nil, nil
		}
		if pull.failure != nil {
			return 0, pull.failure.alert, pull.failure.err
		}

		failure := processFlight3ServerHelloOffer(flightCtx, pull)
		if failure != nil {
			return 0, failure.alert, failure.err
		}
		failure = initializeFlight3HandshakeProtection(
			ctx,
			conn,
			flightCtx,
			pull.nextHandshakeSequence,
			pull.items,
		)
		if failure != nil {
			return abortFlight3(flightCtx, failure)
		}
		nextHandshakeSequence = pull.nextHandshakeSequence
	}

	// A DTLS flight may span multiple datagrams. Once ServerHello installs the
	// handshake read keys, resume at the first protected message instead of
	// requiring ServerHello to be pulled again. RFC 9147 Section 5.7,
	// and 5.8.1:
	// https://www.rfc-editor.org/rfc/rfc9147.html#section-5.7
	// https://www.rfc-editor.org/rfc/rfc9147.html#section-5.8.1
	protectedFlight := pullProtectedHandshakeFlight(
		flightCtx.cache,
		[]dtlsflight.HandshakeCachePullRule{
			{Typ: handshake.TypeEncryptedExtensions, Epoch: EpochHandshake, IsClient: false, Optional: false},
			{Typ: handshake.TypeCertificateRequest, Epoch: EpochHandshake, IsClient: false, Optional: true},
			{Typ: handshake.TypeCertificate, Epoch: EpochHandshake, IsClient: false, Optional: true},
			{Typ: handshake.TypeCertificateVerify, Epoch: EpochHandshake, IsClient: false, Optional: true},
			{Typ: handshake.TypeFinished, Epoch: EpochHandshake, IsClient: false, Optional: false},
		},
		nextHandshakeSequence,
	)
	if !protectedFlight.ready {
		return 0, nil, nil
	}
	if protectedFlight.failure != nil {
		return abortFlight3(flightCtx, protectedFlight.failure)
	}
	failure := handleFlight3ProtectedHandshake(flightCtx, protectedFlight.items)
	if failure != nil {
		return abortFlight3(flightCtx, failure)
	}
	flightCtx.state.HandshakeRecvSequence = protectedFlight.nextHandshakeSequence

	return Flight5, nil, nil
}

func abortFlight3(flightCtx *handshakeContext, failure *flightParseFailure) (Flight, *alert.Alert, error) {
	flightCtx.state.ResetConnectionIDs()
	flightCtx.state.SetSRTPProtectionProfile(0)

	return 0, failure.alert, failure.err
}

func flight3PullServerHello(
	flightCtx *handshakeContext,
) serverHelloPull {
	pull := flightCtx.cache.FullPullMapItems(
		flightCtx.state.HandshakeRecvSequence, flightCtx.state.CipherSuite,
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeServerHello, Epoch: flightCtx.cfg.InitialEpoch, IsClient: false, Optional: false},
	)
	if pull.Err != nil {
		return serverHelloPull{
			ready:   true,
			failure: &flightParseFailure{err: pull.Err},
		}
	}
	if !pull.Ready {
		return serverHelloPull{}
	}

	serverHello, ok := pull.Messages[handshake.TypeServerHello].(*handshake.MessageServerHello)
	if !ok {
		return serverHelloPull{
			ready:   true,
			failure: newFlightParseFailure(alert.InternalError, nil),
		}
	}

	return serverHelloPull{nextHandshakeSequence: pull.NextSequence, serverHello: serverHello, items: pull.Items, ready: true}
}

func processFlight3ServerHelloOffer(flightCtx *handshakeContext, pull serverHelloPull) *flightParseFailure {
	if err := flightCtx.acceptECH(pull.items[0]); err != nil {
		flightCtx.state.ResetConnectionIDs()
		flightCtx.state.SetSRTPProtectionProfile(0)

		return protectedFlightParseFailure(err)
	}

	return processFlight3ServerHello(flightCtx, pull.serverHello)
}

func processFlight3ServerHello(flightCtx *handshakeContext, serverHello *handshake.MessageServerHello) *flightParseFailure {
	versions, failure := validateFlight3ServerHello(serverHello)
	if failure != nil {
		return failure
	}
	offer := flightCtx.state.LocalClientHelloSnapshots.Current()
	if err := negotiation.ValidateServerHelloResponse(offer, serverHello); err != nil {
		return newFlightParseFailure(alert.UnsupportedExtension, err)
	}
	if request := flightCtx.state.HelloRetryRequest; request.HasCookie || request.HasSelectedGroup {
		if err := negotiation.ValidateServerHelloAfterRetry(request, serverHello); err != nil {
			return newFlightParseFailure(alert.IllegalParameter, err)
		}
	}
	decision := negotiation.DecideConnectionID(offer, serverHello.Extensions)
	flightCtx.state.RemoteVersions = versions
	flightCtx.state.LocalVersion = protocol.Version1_3

	selectedCipherSuite, dtlsAlert, err := selectServerHelloCipherSuite(serverHello, flightCtx.cfg)
	if err != nil {
		return newFlightParseFailure(dtlsAlert.Description, err)
	}
	flightCtx.state.CipherSuite = selectedCipherSuite
	if failure := selectServerPSK(flightCtx, serverHello); failure != nil {
		return failure
	}
	flightCtx.state.RemoteRandom = serverHello.Random
	flightCtx.cfg.Log.Tracef("[handshake13] use cipher suite: %s", selectedCipherSuite.String())

	if !flightCtx.state.PSKOnly {
		if failure := applyFlight3ServerKeyShare(flightCtx, serverHelloKeyShare(serverHello.Extensions)); failure != nil {
			return failure
		}
	}
	flightCtx.state.CommitNegotiatedExtensions(decision)

	return nil
}

func validateFlight3ServerHello(serverHello *handshake.MessageServerHello) ([]protocol.Version, *flightParseFailure) {
	if IsHelloRetryRequest(serverHello) {
		return nil, newFlightParseFailure(
			alert.UnexpectedMessage,
			dtlserrors.ErrUnexpectedSecondHelloRetryRequest,
		)
	}

	if serverHello.Version != protocol.Version1_2 {
		return nil, newFlightParseFailure(alert.ProtocolVersion, dtlserrors.ErrUnsupportedProtocolVersion)
	}

	versions, seenSupportedVersions, err := ServerHelloSelectedVersions(serverHello.Extensions)
	if err != nil {
		return nil, newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrInvalidServerHello)
	}
	if !seenSupportedVersions || versions[0] != protocol.Version1_3 {
		return nil, newFlightParseFailure(alert.ProtocolVersion, dtlserrors.ErrUnsupportedProtocolVersion)
	}

	return versions, nil
}

func applyFlight3ServerKeyShare(flightCtx *handshakeContext, serverShare *extension13.KeyShareEntry) *flightParseFailure {
	if serverShare == nil {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrServerKeyShareMissing)
	}
	localKeypair, ok := flightCtx.state.LocalKeypairs[serverShare.Group]
	if !ok || localKeypair == nil {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrServerKeyShareUnknownGroup)
	}

	keyAgreementSecret, err := prf.PreMasterSecret(serverShare.KeyExchange, localKeypair.PrivateKey, serverShare.Group)
	if err != nil {
		return newFlightParseFailure(alert.InternalError, err)
	}
	flightCtx.state.KeyAgreementSecret = keyAgreementSecret
	flightCtx.state.SelectedGroup = serverShare.Group
	flightCtx.state.RemoteKeyEntries = cloneKeyShareEntries([]extension13.KeyShareEntry{*serverShare})
	flightCtx.state.HasRemoteKeyEntries = true

	return nil
}

func initializeFlight3HandshakeProtection(ctx context.Context, conn dtlsflight.Conn, flightCtx *handshakeContext, serverHelloSeq int, items []dtlsflight.DecodedHandshakeCacheItem) *flightParseFailure {
	if failure := flightCtx.handleInboundHandshake(items); failure != nil {
		return failure
	}
	flightCtx.state.HandshakeRecvSequence = serverHelloSeq
	if flightCtx.handshakeTrafficSecretDeriver != nil {
		if err := flightCtx.handshakeTrafficSecretDeriver(flightCtx.state); err != nil {
			return newFlightParseFailure(alert.InternalError, err)
		}
	}
	if flightCtx.handshakeRecordProtectionInitializer == nil {
		return nil
	}
	if err := flightCtx.handshakeRecordProtectionInitializer(flightCtx.state); err != nil {
		return newFlightParseFailure(alert.InternalError, err)
	}
	// During the handshake, ACK records MUST be sent with an epoch which is equal to or higher
	// than the record which is being acknowledged.
	// ....
	// if the client receives only the ServerHello and Certificate and wishes to ACK them
	// in a single record, it must do so in epoch 2, as it is required to use an epoch
	// greater than or equal to 2 and cannot yet send with any greater epoch.
	//
	// https://datatracker.ietf.org/doc/html/rfc9147#section-7
	flightCtx.state.SetLocalEpoch(EpochHandshake)
	flightCtx.state.SetRemoteEpoch(EpochHandshake)
	if conn == nil {
		return nil
	}
	if err := conn.HandleQueuedPackets(ctx); err != nil {
		return newFlightParseFailure(alert.InternalError, err)
	}

	return nil
}

func handleFlight3ProtectedHandshake(flightCtx *handshakeContext, items []dtlsflight.DecodedHandshakeCacheItem) *flightParseFailure {
	flightCtx.state.RemoteCertificateRequest = nil
	offer := flightCtx.state.LocalClientHelloSnapshots.Current()
	var srtpDecision negotiation.SRTPDecision
	var encryptedExtensions *handshake.MessageEncryptedExtensions
	for _, item := range items {
		if item.Parsed == nil {
			continue
		}
		switch message := item.Parsed.Message.(type) {
		case *handshake.MessageEncryptedExtensions:
			encryptedExtensions = message
			var failure *flightParseFailure
			srtpDecision, failure = validateEncryptedExtensions(flightCtx, offer, message)
			if failure != nil {
				return failure
			}
		case *handshake13.MessageCertificateRequest:
			flightCtx.state.RemoteCertificateRequest = message
		}
	}
	if flightCtx.protectedHandshakeHandler == nil {
		return newFlightParseFailure(alert.InternalError, dtlserrors.ErrHandshakeTranscriptHashNotSelected)
	}
	dtlsflight.CommitSRTP(flightCtx.state.Common, srtpDecision)
	if err := flightCtx.protectedHandshakeHandler(flightCtx.state.CipherSuite, items); err != nil {
		return protectedFlightParseFailure(err)
	}
	if encryptedExtensions == nil {
		return nil
	}

	return validateEarlyDataResponse(flightCtx.state, encryptedExtensions)
}

func validateEarlyDataResponse(state *dtlsstate.State13, message *handshake.MessageEncryptedExtensions) *flightParseFailure {
	accepted := slices.ContainsFunc(message.Extensions, func(value extension.Value) bool {
		return value.ExtensionType() == extension.TypeEarlyData
	})
	if accepted {
		if state.EarlyDataStatus != dtlsstate.EarlyDataReady || len(state.PSK) == 0 || state.PSKIdentity != 0 {
			return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrPreSharedKeyFormat)
		}
		ticket := state.LocalPSKs[0].Ticket
		if ticket == nil || ticket.CipherSuite != state.CipherSuite.ID() || ticket.NegotiatedProtocol != state.NegotiatedProtocol {
			return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrPreSharedKeyFormat)
		}
		state.EarlyDataStatus = dtlsstate.EarlyDataAccepted
	} else if state.EarlyDataStatus == dtlsstate.EarlyDataReady {
		state.EarlyDataStatus = dtlsstate.EarlyDataRejected
	}

	return nil
}

func flight3Generate(
	conn dtlsflight.Conn,
	flightCtx *handshakeContext,
) ([]*dtlsflight.Outbound, *alert.Alert, error) {
	if !slices.Contains(flightCtx.state.RemoteVersions, protocol.Version1_3) {
		return nil, nil, dtlserrors.ErrNoCommonProtocolVersion
	}

	request := flightCtx.state.HelloRetryRequest
	var freshShare *extension13.KeyShareEntry
	if request.HasSelectedGroup {
		keypair, err := elliptic.GenerateKeypair(request.SelectedGroup)
		if err != nil {
			return nil, nil, err
		}
		entry := extension13.KeyShareEntry{Group: keypair.Curve, KeyExchange: keypair.PublicKey}
		freshShare = &entry
		flightCtx.state.LocalKeyEntries = []extension13.KeyShareEntry{entry}
		flightCtx.state.LocalKeypairs = map[elliptic.Curve]*elliptic.Keypair{entry.Group: keypair}
	}

	clientHello, err := negotiation.BuildClientHelloRetry(flightCtx.state.LocalClientHelloSnapshots.Initial(), request, freshShare)
	if err != nil {
		return nil, nil, err
	}
	clientHello, snapshot, err := flightCtx.finalizeClientHello(flightCtx.state, flightCtx.cfg, clientHello, conn)
	if err != nil {
		return nil, nil, err
	}
	if err := negotiation.ValidateClientHelloRetry(flightCtx.state.LocalClientHelloSnapshots.Initial(), snapshot, request); err != nil {
		return nil, nil, err
	}
	if err := flightCtx.state.RecordLocalClientHello(snapshot); err != nil {
		return nil, nil, err
	}
	content := handshake.Handshake{Message: clientHello}

	return []*dtlsflight.Outbound{
		{
			Content: &content,
		},
	}, nil, nil
}

// Validate the selected PSK and key exchange mode.
// https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.11
func selectServerPSK(flightCtx *handshakeContext, hello *handshake.MessageServerHello) *flightParseFailure {
	for _, value := range hello.Extensions {
		selected, ok := value.(*extension13.SelectedPSK)
		if !ok {
			continue
		}

		return applyServerPSK(flightCtx, hello, selected)
	}
	if flightCtx.cfg.GetPSKs != nil && (flightCtx.state.ECH == nil || !flightCtx.state.ECH.Rejected) {
		return newFlightParseFailure(alert.HandshakeFailure, dtlserrors.ErrPSKNotNegotiated)
	}

	return nil
}

func applyServerPSK(flightCtx *handshakeContext, hello *handshake.MessageServerHello, selected *extension13.SelectedPSK) *flightParseFailure {
	if int(selected.Identity) >= len(flightCtx.state.LocalPSKs) {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrPreSharedKeyFormat)
	}
	psk := flightCtx.state.LocalPSKs[selected.Identity]
	if psk.Hash.Size() != flightCtx.state.CipherSuite.HashFunc()().Size() {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrPreSharedKeyFormat)
	}
	mode := extension13.PSKDHEKE
	if serverHelloKeyShare(hello.Extensions) == nil {
		mode = extension13.PSKKE
	}
	if failure := validateServerPSKMode(flightCtx, mode, psk.External); failure != nil {
		return failure
	}
	flightCtx.state.PSKOnly = mode == extension13.PSKKE
	if flightCtx.state.PSKOnly {
		flightCtx.state.SelectedGroup = 0
		flightCtx.state.KeyAgreementSecret = make([]byte, psk.Hash.Size())
	}
	flightCtx.state.PSK = psk.Secret
	flightCtx.state.PSKIdentity = selected.Identity
	flightCtx.state.IdentityHint = bytes.Clone(psk.IdentityHint)
	if psk.External {
		flightCtx.state.IdentityHint = bytes.Clone(psk.Identity)
	}
	flightCtx.state.PeerCertificates = util.CloneByteSlices(psk.PeerCertificates)

	return nil
}

func validateServerPSKMode(flightCtx *handshakeContext, mode extension13.PSKKeyExchangeMode, external bool) *flightParseFailure {
	if !external && mode != extension13.PSKDHEKE {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrNoPskKeyExchangeMode)
	}
	raw, _ := flightCtx.state.LocalClientHelloSnapshots.Current().Extension(extension.TypePSKKeyExchangeModes)
	var modes extension13.PSKKeyExchangeModes
	if modes.UnmarshalData(raw.Data) != nil || !slices.Contains(modes.Modes, mode) {
		return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrNoPskKeyExchangeMode)
	}

	return nil
}

func validateALPNResponse(ctx *handshakeContext, message *handshake.MessageEncryptedExtensions) *flightParseFailure {
	ctx.state.NegotiatedProtocol = ""
	for _, value := range message.Extensions {
		selection, ok := value.(*extension.ALPNSelection)
		if !ok {
			continue
		}
		raw, offered := ctx.state.LocalClientHelloSnapshots.Current().Extension(extension.TypeALPN)
		var offer extension.ALPNOffer
		if !offered || offer.UnmarshalData(raw.Data) != nil || !slices.Contains(offer.Protocols, selection.Protocol) {
			return newFlightParseFailure(alert.IllegalParameter, dtlserrors.ErrALPNNoAppProto)
		}
		ctx.state.NegotiatedProtocol = selection.Protocol
	}

	return nil
}

func validateEncryptedExtensions(ctx *handshakeContext, offer negotiation.ClientHelloSnapshot, message *handshake.MessageEncryptedExtensions) (negotiation.SRTPDecision, *flightParseFailure) {
	if err := negotiation.ValidateResponseExtensions(offer, message.Extensions, nil); err != nil {
		return negotiation.SRTPDecision{}, newFlightParseFailure(alert.UnsupportedExtension, err)
	}
	decision, err := negotiation.ValidateSRTPSelection(offer, message.Extensions, ctx.cfg.LocalSRTPProtectionProfiles)
	if err != nil {
		var dtlsAlert *alert.Alert
		if !errors.As(err, &dtlsAlert) {
			return decision, newFlightParseFailure(alert.InternalError, err)
		}

		return decision, &flightParseFailure{alert: dtlsAlert, err: err}
	}
	if failure := validateALPNResponse(ctx, message); failure != nil {
		return decision, failure
	}

	return decision, nil
}
