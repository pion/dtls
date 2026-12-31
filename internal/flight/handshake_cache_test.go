// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package flight_test

import (
	"testing"

	"github.com/pion/dtls/v4/internal/ciphersuite"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlsflight "github.com/pion/dtls/v4/internal/flight"
	cryptosuite "github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	handshake12 "github.com/pion/dtls/v4/pkg/protocol/handshake/dtls12"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientHelloRetransmit(t *testing.T) {
	const messageLength = 4

	makePacket := func(sequence uint16, offset uint32, fragment string) []byte {
		t.Helper()
		fragmentLength := len(fragment)
		if fragmentLength > messageLength {
			assert.Fail(t, "test fragment exceeds the ClientHello length")

			return nil
		}

		header := handshake.Header{
			Type:            handshake.TypeClientHello,
			MessageSequence: sequence,
			Length:          messageLength,
			FragmentOffset:  offset,
			FragmentLength:  uint32(fragmentLength),
		}
		raw, err := header.Marshal()
		assert.NoError(t, err)

		return append(raw, fragment...)
	}

	original := makePacket(1, 0, "abcd")
	firstFragment := makePacket(1, 0, "ab")
	lastFragment := makePacket(1, 2, "cd")

	type step struct {
		packet       []byte
		wantComplete bool
	}

	for _, testCase := range []struct {
		name  string
		steps []step
	}{
		{
			name: "complete",
			steps: []step{
				{packet: original, wantComplete: true},
				{packet: original, wantComplete: true},
			},
		},
		{
			name:  "older flight",
			steps: []step{{packet: makePacket(0, 0, "abcd")}},
		},
		{
			name:  "changed content",
			steps: []step{{packet: makePacket(1, 0, "abce")}},
		},
		{
			name: "fragmented",
			steps: []step{
				{packet: firstFragment},
				{packet: lastFragment, wantComplete: true},
			},
		},
		{
			name: "reordered",
			steps: []step{
				{packet: lastFragment},
				{packet: firstFragment, wantComplete: true},
			},
		},
		{
			name: "overlapping fragments",
			steps: []step{
				{packet: firstFragment},
				{packet: makePacket(1, 1, "bc")},
				{packet: lastFragment, wantComplete: true},
			},
		},
		{
			name: "repeated partial",
			steps: []step{
				{packet: firstFragment},
				{packet: firstFragment},
			},
		},
		{
			name:  "truncated",
			steps: []step{{packet: original[:len(original)-1]}},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cache := dtlsflight.NewCache()
			cache.Push(original, 0, 1, handshake.TypeClientHello, true)

			for i, step := range testCase.steps {
				assert.Equal(t, step.wantComplete, cache.IsClientHelloRetransmit(step.packet), "step %d", i)
			}
		})
	}
}

func cacheItem(typ handshake.Type, client bool, epoch uint64, sequence uint16, data byte) dtlsflight.HandshakeCacheItem {
	return dtlsflight.HandshakeCacheItem{Typ: typ, IsClient: client, Epoch: epoch, MessageSequence: sequence, Data: []byte{data}}
}

func cacheRule(typ handshake.Type, client bool, epoch uint64) dtlsflight.HandshakeCachePullRule {
	return dtlsflight.HandshakeCachePullRule{Typ: typ, Epoch: epoch, IsClient: client}
}

func TestHandshakeCacheSinglePush(t *testing.T) {
	for _, test := range []struct {
		Name     string
		Rule     []dtlsflight.HandshakeCachePullRule
		Input    []dtlsflight.HandshakeCacheItem
		Expected []byte
	}{
		{Name: "Single Push", Input: []dtlsflight.HandshakeCacheItem{cacheItem(0, true, 0, 0, 0)}, Rule: []dtlsflight.HandshakeCachePullRule{cacheRule(0, true, 0)}, Expected: []byte{0x00}},
		{Name: "Multi Push", Input: []dtlsflight.HandshakeCacheItem{cacheItem(0, true, 0, 0, 0), cacheItem(1, true, 0, 1, 1), cacheItem(2, true, 0, 2, 2)}, Rule: []dtlsflight.HandshakeCachePullRule{cacheRule(0, true, 0), cacheRule(1, true, 0), cacheRule(2, true, 0)}, Expected: []byte{0x00, 0x01, 0x02}},
		{
			Name:  "Multi Push, Rules set order",
			Input: []dtlsflight.HandshakeCacheItem{cacheItem(2, true, 0, 2, 2), cacheItem(0, true, 0, 0, 0), cacheItem(1, true, 0, 1, 1)},
			Rule: []dtlsflight.HandshakeCachePullRule{
				cacheRule(0, true, 0), cacheRule(1, true, 0), cacheRule(2, true, 0),
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},

		{Name: "Multi Push, Dupe Seqnum", Input: []dtlsflight.HandshakeCacheItem{cacheItem(0, true, 0, 0, 0), cacheItem(1, true, 0, 1, 1), cacheItem(1, true, 0, 1, 1)}, Rule: []dtlsflight.HandshakeCachePullRule{cacheRule(0, true, 0), cacheRule(1, true, 0)}, Expected: []byte{0x00, 0x01}},
		{
			Name:  "Multi Push, Dupe Seqnum Client/Server",
			Input: []dtlsflight.HandshakeCacheItem{cacheItem(0, true, 0, 0, 0), cacheItem(1, true, 0, 1, 1), cacheItem(1, false, 0, 1, 2)},
			Rule: []dtlsflight.HandshakeCachePullRule{
				cacheRule(0, true, 0), cacheRule(1, true, 0), cacheRule(1, false, 0),
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name:  "Multi Push, Dupe Seqnum with Unique HandshakeType",
			Input: []dtlsflight.HandshakeCacheItem{cacheItem(1, true, 0, 0, 0), cacheItem(2, true, 0, 1, 1), cacheItem(3, false, 0, 0, 2)},
			Rule: []dtlsflight.HandshakeCachePullRule{
				cacheRule(1, true, 0), cacheRule(2, true, 0), cacheRule(3, false, 0),
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name:  "Multi Push, Wrong epoch",
			Input: []dtlsflight.HandshakeCacheItem{cacheItem(1, true, 0, 0, 0), cacheItem(2, true, 1, 1, 1), cacheItem(2, true, 0, 2, 0x11), cacheItem(3, false, 0, 0, 2), cacheItem(3, false, 1, 0, 0x12), cacheItem(3, false, 2, 0, 0x12)},
			Rule: []dtlsflight.HandshakeCachePullRule{
				cacheRule(1, true, 0), cacheRule(2, true, 1), cacheRule(3, false, 0),
			},
			Expected: []byte{0x00, 0x01, 0x02},
		},
		{
			Name:     "Full Width Epoch",
			Input:    []dtlsflight.HandshakeCacheItem{cacheItem(1, true, 3, 0, 0), cacheItem(1, true, 1<<32+3, 1, 1)},
			Rule:     []dtlsflight.HandshakeCachePullRule{cacheRule(1, true, 1<<32+3)},
			Expected: []byte{1},
		},
	} {
		h := dtlsflight.NewCache()
		for _, i := range test.Input {
			h.Push(i.Data, i.Epoch, i.MessageSequence, i.Typ, i.IsClient)
		}
		verifyData := h.PullAndMerge(test.Rule...)
		assert.Equal(t, test.Expected, verifyData)
	}
}

func TestHandshakeCachePullExact(t *testing.T) {
	cache := dtlsflight.NewCache()
	cache.Push([]byte{1}, 2, 3, handshake.TypeFinished, true)
	cache.Push([]byte{2}, 2, 3, handshake.TypeNewSessionTicket, false)

	item, ok := cache.PullExact(3, false)
	require.True(t, ok)
	assert.Equal(t, handshake.TypeNewSessionTicket, item.Typ)
	assert.Equal(t, []byte{2}, item.Data)

	_, ok = cache.PullExact(4, false)
	assert.False(t, ok)
	cache.Push([]byte{3}, 3, 4, handshake.TypeNewSessionTicket, false)
	cache.DiscardBefore(3, 4, false)
	_, ok = cache.PullExact(3, true)
	assert.False(t, ok)
	_, ok = cache.PullExact(3, false)
	assert.False(t, ok)
	item, ok = cache.PullExact(4, false)
	require.True(t, ok)
	assert.Equal(t, []byte{3}, item.Data)
}

func TestHandshakeCachePushBounded(t *testing.T) {
	cache := dtlsflight.NewCache()
	for sequence := range uint16(1000) {
		require.NoError(t, cache.PushBounded(nil, 2, sequence, handshake.TypeCertificate, false))
	}
	// Retransmissions cost no additional space, even when the cache is full.
	require.NoError(t, cache.PushBounded(nil, 2, 0, handshake.TypeCertificate, false))
	assert.ErrorIs(t, cache.PushBounded(nil, 2, 1000, handshake.TypeCertificate, false), dtlserrors.ErrHandshakeCacheOverflow)

	// Released messages return their share of the budget.
	cache.DiscardBefore(3, 0, false)
	require.NoError(t, cache.PushBounded(make([]byte, 8_000_000), 3, 0, handshake.TypeNewSessionTicket, false))
	assert.ErrorIs(t, cache.PushBounded([]byte{0}, 3, 1, handshake.TypeNewSessionTicket, false), dtlserrors.ErrHandshakeCacheOverflow)
	cache.DiscardBefore(3, 1, false)
	require.NoError(t, cache.PushBounded([]byte{0}, 3, 1, handshake.TypeNewSessionTicket, false))
}

func TestHandshakeCachePushCopiesData(t *testing.T) {
	data := []byte{1, 2, 3}
	cache := dtlsflight.NewCache()
	cache.Push(data, 0, 0, handshake.TypeFinished, true)
	data[0] = 9

	item, ok := cache.PullExact(0, true)
	require.True(t, ok)
	assert.Equal(t, []byte{1, 2, 3}, item.Data)
}

func TestHandshakeCacheFullPullMapItemsReturnsAcceptedRawItems(t *testing.T) {
	cipherSuiteID := uint16(cryptosuite.TLS_AES_128_GCM_SHA256)
	rawClientHello := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageClientHello{Version: protocol.Version1_2, CipherSuiteIDs: []uint16{uint16(cryptosuite.TLS_AES_128_GCM_SHA256)}, CompressionMethods: dtlsflight.DefaultCompressionMethods()})
	rawServerHello := marshalHandshakeCacheTestMessage(t, 1, &handshake.MessageServerHello{Version: protocol.Version1_2, CipherSuiteID: &cipherSuiteID, CompressionMethod: dtlsflight.DefaultCompressionMethods()[0]})

	cache := dtlsflight.NewCache()
	cache.Push(rawServerHello, 0, 1, handshake.TypeServerHello, false)
	cache.Push(rawClientHello, 0, 0, handshake.TypeClientHello, true)

	pull := cache.FullPullMapItems(0, nil,
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false},
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeServerHello, Epoch: 0, IsClient: false, Optional: false},
	)

	require.NoError(t, pull.Err)
	require.True(t, pull.Ready)
	assert.Equal(t, 2, pull.NextSequence)
	require.IsType(t, &handshake.MessageClientHello{}, pull.Messages[handshake.TypeClientHello])
	require.IsType(t, &handshake.MessageServerHello{}, pull.Messages[handshake.TypeServerHello])
	require.Len(t, pull.Items, 2)
	assert.Equal(t, rawClientHello, pull.Items[0].Raw.Data)
	assert.Equal(t, rawServerHello, pull.Items[1].Raw.Data)
	require.NotNil(t, pull.Items[0].Parsed)
	require.NotNil(t, pull.Items[1].Parsed)
	assert.Same(t, pull.Messages[handshake.TypeClientHello], pull.Items[0].Parsed.Message)
	assert.Same(t, pull.Messages[handshake.TypeServerHello], pull.Items[1].Parsed.Message)

	secondPull := cache.FullPullMapItems(0, nil,
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false},
		dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeServerHello, Epoch: 0, IsClient: false, Optional: false},
	)
	require.NoError(t, secondPull.Err)
	require.True(t, secondPull.Ready)
	assert.Same(t, pull.Items[0].Parsed, secondPull.Items[0].Parsed)
	assert.Same(t, pull.Items[1].Parsed, secondPull.Items[1].Parsed)
}

func TestHandshakeCachePullResultDistinguishesIncompleteAndMalformed(t *testing.T) {
	rule := dtlsflight.HandshakeCachePullRule{
		Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false,
	}

	t.Run("missing", func(t *testing.T) {
		pull := dtlsflight.NewCache().FullPullMapItems(7, nil, rule)
		assert.False(t, pull.Ready)
		assert.NoError(t, pull.Err)
		assert.Equal(t, 7, pull.NextSequence)
	})

	t.Run("sequence gap", func(t *testing.T) {
		raw := marshalHandshakeCacheTestMessage(t, 1, &handshake.MessageClientHello{Version: protocol.Version1_2, CompressionMethods: dtlsflight.DefaultCompressionMethods()})
		cache := dtlsflight.NewCache()
		cache.Push(raw, 0, 1, handshake.TypeClientHello, true)

		pull := cache.FullPullMapItems(0, nil, rule)
		assert.False(t, pull.Ready)
		assert.NoError(t, pull.Err)
		assert.Equal(t, 0, pull.NextSequence)
	})

	t.Run("malformed complete message", func(t *testing.T) {
		cache := dtlsflight.NewCache()
		cache.Push([]byte{byte(handshake.TypeClientHello)}, 0, 0, handshake.TypeClientHello, true)

		pull := cache.FullPullMapItems(0, nil, rule)
		assert.True(t, pull.Ready)
		assert.ErrorIs(t, pull.Err, dtlserrors.ErrBufferTooSmall)
		var got *alert.Alert
		require.ErrorAs(t, pull.Err, &got)
		assert.Equal(t, alert.DecodeError, got.Description)
	})
}

func TestHandshakeCachePullValidatesMetadataAndHeader(t *testing.T) {
	valid := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageClientHello{Version: protocol.Version1_2, CompressionMethods: dtlsflight.DefaultCompressionMethods()})
	rule := dtlsflight.HandshakeCachePullRule{
		Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false,
	}

	tests := map[string]struct {
		data []byte
		typ  handshake.Type
		seq  uint16
	}{
		"header sequence": {data: marshalHandshakeCacheTestMessage(t, 1, &handshake.MessageClientHello{Version: protocol.Version1_2, CompressionMethods: dtlsflight.DefaultCompressionMethods()}), typ: handshake.TypeClientHello},
		"header type":     {data: marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageServerHello{Version: protocol.Version1_2, CipherSuiteID: new(uint16), CompressionMethod: dtlsflight.DefaultCompressionMethods()[0]}), typ: handshake.TypeClientHello},
		"fragment offset": {
			data: func() []byte {
				data := append([]byte(nil), valid...)
				data[8] = 1

				return data
			}(),
			typ: handshake.TypeClientHello,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cache := dtlsflight.NewCache()
			cache.Push(test.data, 0, test.seq, test.typ, true)

			pull := cache.FullPullMapItems(0, nil, rule)
			require.True(t, pull.Ready)
			assert.ErrorIs(t, pull.Err, dtlserrors.ErrInvalidHandshakeTranscriptMessage)
			var got *alert.Alert
			require.ErrorAs(t, pull.Err, &got)
			assert.Equal(t, alert.DecodeError, got.Description)
		})
	}
}

func TestHandshakeCachePullPreservesExtensionAlert(t *testing.T) {
	raw := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageClientHello{Version: protocol.Version1_2, CompressionMethods: dtlsflight.DefaultCompressionMethods(), Extensions: []extension.Value{extension.Raw{Type: 0xfefe}, extension.Raw{Type: 0xfefe}}})
	cache := dtlsflight.NewCache()
	cache.Push(raw, 0, 0, handshake.TypeClientHello, true)

	pull := cache.FullPullMapItems(0, nil, dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false})
	require.True(t, pull.Ready)
	assert.ErrorIs(t, pull.Err, dtlserrors.ErrDuplicateExtension)
	var got *alert.Alert
	require.ErrorAs(t, pull.Err, &got)
	assert.Equal(t, alert.IllegalParameter, got.Description)
}

func TestHandshakeCachePullRejectsUnexpectedMessageAtRequiredSequence(t *testing.T) {
	cache := dtlsflight.NewCache()
	cache.Push([]byte{byte(handshake.TypeServerHello)}, 0, 0, handshake.TypeServerHello, true)

	pull := cache.FullPullMapItems(0, nil, dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false})
	require.True(t, pull.Ready)
	assert.ErrorIs(t, pull.Err, dtlserrors.ErrUnexpectedHandshakeMessage)
	var got *alert.Alert
	require.ErrorAs(t, pull.Err, &got)
	assert.Equal(t, alert.UnexpectedMessage, got.Description)
}

func TestHandshakeCachePullOptionalRules(t *testing.T) {
	helloVerifyRule := dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeHelloVerifyRequest, Epoch: 0, IsClient: false, Optional: true}
	serverHelloRule := dtlsflight.HandshakeCachePullRule{Typ: handshake.TypeServerHello, Epoch: 0, IsClient: false, Optional: true}

	t.Run("skip to later rule", func(t *testing.T) {
		cipherSuiteID := uint16(cryptosuite.TLS_AES_128_GCM_SHA256)
		raw := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageServerHello{Version: protocol.Version1_2, CipherSuiteID: &cipherSuiteID, CompressionMethod: dtlsflight.DefaultCompressionMethods()[0]})
		cache := dtlsflight.NewCache()
		cache.Push(raw, 0, 0, handshake.TypeServerHello, false)

		pull := cache.FullPullMapItems(0, nil, helloVerifyRule, serverHelloRule)
		require.NoError(t, pull.Err)
		require.True(t, pull.Ready)
		require.IsType(t, &handshake.MessageServerHello{}, pull.Messages[handshake.TypeServerHello])
	})

	t.Run("unexpected message", func(t *testing.T) {
		raw := marshalHandshakeCacheTestMessage(t, 0, &handshake12.MessageCertificate{})
		cache := dtlsflight.NewCache()
		cache.Push(raw, 0, 0, handshake.TypeCertificate, false)

		pull := cache.FullPullMapItems(0, nil, helloVerifyRule, serverHelloRule)
		require.True(t, pull.Ready)
		assert.ErrorIs(t, pull.Err, dtlserrors.ErrUnexpectedHandshakeMessage)
		var got *alert.Alert
		require.ErrorAs(t, pull.Err, &got)
		assert.Equal(t, alert.UnexpectedMessage, got.Description)
	})
}

func TestHandshakeCacheFullPullMapOneOfItems(t *testing.T) {
	rules := []dtlsflight.HandshakeCachePullRule{{Typ: handshake.TypeServerHello, Epoch: 0, IsClient: false}, {Typ: handshake.TypeHelloVerifyRequest, Epoch: 0, IsClient: false}}

	t.Run("allowed message", func(t *testing.T) {
		raw := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: []byte{0x01}})
		cache := dtlsflight.NewCache()
		cache.Push(raw, 0, 0, handshake.TypeHelloVerifyRequest, false)

		pull := cache.FullPullMapOneOfItems(0, nil, rules...)
		require.NoError(t, pull.Err)
		require.True(t, pull.Ready)
		assert.Equal(t, 1, pull.NextSequence)
		require.IsType(t, &handshake.MessageHelloVerifyRequest{}, pull.Messages[handshake.TypeHelloVerifyRequest])
	})

	t.Run("missing", func(t *testing.T) {
		pull := dtlsflight.NewCache().FullPullMapOneOfItems(0, nil, rules...)
		assert.False(t, pull.Ready)
		assert.NoError(t, pull.Err)
	})

	t.Run("unexpected message", func(t *testing.T) {
		raw := marshalHandshakeCacheTestMessage(t, 0, &handshake12.MessageCertificate{})
		cache := dtlsflight.NewCache()
		cache.Push(raw, 0, 0, handshake.TypeCertificate, false)

		pull := cache.FullPullMapOneOfItems(0, nil, rules...)
		require.True(t, pull.Ready)
		assert.ErrorIs(t, pull.Err, dtlserrors.ErrUnexpectedHandshakeMessage)
		var got *alert.Alert
		require.ErrorAs(t, pull.Err, &got)
		assert.Equal(t, alert.UnexpectedMessage, got.Description)
	})

	t.Run("conflicting allowed messages", func(t *testing.T) {
		cipherSuiteID := uint16(cryptosuite.TLS_AES_128_GCM_SHA256)
		serverHello := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageServerHello{Version: protocol.Version1_2, CipherSuiteID: &cipherSuiteID, CompressionMethod: dtlsflight.DefaultCompressionMethods()[0]})
		helloVerifyRequest := marshalHandshakeCacheTestMessage(t, 0, &handshake.MessageHelloVerifyRequest{Version: protocol.Version1_2, Cookie: []byte{0x01}})
		cache := dtlsflight.NewCache()
		cache.Push(serverHello, 0, 0, handshake.TypeServerHello, false)
		cache.Push(helloVerifyRequest, 0, 0, handshake.TypeHelloVerifyRequest, false)

		pull := cache.FullPullMapOneOfItems(0, nil, rules...)
		require.True(t, pull.Ready)
		assert.ErrorIs(t, pull.Err, dtlserrors.ErrUnexpectedHandshakeMessage)
		var got *alert.Alert
		require.ErrorAs(t, pull.Err, &got)
		assert.Equal(t, alert.UnexpectedMessage, got.Description)
	})
}

func TestHandshakeCachePullRejectsSequenceOverflow(t *testing.T) {
	rule := dtlsflight.HandshakeCachePullRule{
		Typ: handshake.TypeClientHello, Epoch: 0, IsClient: true, Optional: false,
	}
	pull := dtlsflight.NewCache().FullPullMapItems(-1, nil, rule)
	require.True(t, pull.Ready)
	assert.ErrorIs(t, pull.Err, dtlserrors.ErrHandshakeSequenceOverflow)
	var got *alert.Alert
	require.ErrorAs(t, pull.Err, &got)
	assert.Equal(t, alert.DecodeError, got.Description)

	pull = dtlsflight.NewCache().FullPullMapOneOfItems(-1, nil, rule)
	require.True(t, pull.Ready)
	assert.ErrorIs(t, pull.Err, dtlserrors.ErrHandshakeSequenceOverflow)
	got = nil
	require.ErrorAs(t, pull.Err, &got)
	assert.Equal(t, alert.DecodeError, got.Description)
}

func marshalHandshakeCacheTestMessage(t *testing.T, seq uint16, message handshake.Message) []byte {
	t.Helper()

	raw, err := (&handshake.Handshake{
		Header:  handshake.Header{MessageSequence: seq},
		Message: message,
	}).Marshal()
	require.NoError(t, err)

	return raw
}

func TestHandshakeCacheSessionHash(t *testing.T) {
	for _, test := range []struct {
		Name     string
		Rule     []dtlsflight.HandshakeCachePullRule
		Input    []dtlsflight.HandshakeCacheItem
		Expected []byte
	}{
		{
			Name: "Standard Handshake",
			Input: []dtlsflight.HandshakeCacheItem{
				{Typ: handshake.TypeClientHello, IsClient: true, Epoch: 0, MessageSequence: 0, Data: []byte{0x00}},
				{Typ: handshake.TypeServerHello, IsClient: false, Epoch: 0, MessageSequence: 1, Data: []byte{0x01}},
				{Typ: handshake.TypeCertificate, IsClient: false, Epoch: 0, MessageSequence: 2, Data: []byte{0x02}},
				{Typ: handshake.TypeServerKeyExchange, IsClient: false, Epoch: 0, MessageSequence: 3, Data: []byte{0x03}},
				{Typ: handshake.TypeServerHelloDone, IsClient: false, Epoch: 0, MessageSequence: 4, Data: []byte{0x04}},
				{Typ: handshake.TypeClientKeyExchange, IsClient: true, Epoch: 0, MessageSequence: 5, Data: []byte{0x05}},
			},
			Expected: []byte{0x17, 0xe8, 0x8d, 0xb1, 0x87, 0xaf, 0xd6, 0x2c, 0x16, 0xe5, 0xde, 0xbf, 0x3e, 0x65, 0x27, 0xcd, 0x00, 0x6b, 0xc0, 0x12, 0xbc, 0x90, 0xb5, 0x1a, 0x81, 0x0c, 0xd8, 0x0c, 0x2d, 0x51, 0x1f, 0x43},
		},
		{
			Name: "Handshake With Client Cert Request",
			Input: []dtlsflight.HandshakeCacheItem{
				{Typ: handshake.TypeClientHello, IsClient: true, Epoch: 0, MessageSequence: 0, Data: []byte{0x00}},
				{Typ: handshake.TypeServerHello, IsClient: false, Epoch: 0, MessageSequence: 1, Data: []byte{0x01}},
				{Typ: handshake.TypeCertificate, IsClient: false, Epoch: 0, MessageSequence: 2, Data: []byte{0x02}},
				{Typ: handshake.TypeServerKeyExchange, IsClient: false, Epoch: 0, MessageSequence: 3, Data: []byte{0x03}},
				{Typ: handshake.TypeCertificateRequest, IsClient: false, Epoch: 0, MessageSequence: 4, Data: []byte{0x04}},
				{Typ: handshake.TypeServerHelloDone, IsClient: false, Epoch: 0, MessageSequence: 5, Data: []byte{0x05}},
				{Typ: handshake.TypeClientKeyExchange, IsClient: true, Epoch: 0, MessageSequence: 6, Data: []byte{0x06}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
		{
			Name: "Handshake Ignores after ClientKeyExchange",
			Input: []dtlsflight.HandshakeCacheItem{
				{Typ: handshake.TypeClientHello, IsClient: true, Epoch: 0, MessageSequence: 0, Data: []byte{0x00}},
				{Typ: handshake.TypeServerHello, IsClient: false, Epoch: 0, MessageSequence: 1, Data: []byte{0x01}},
				{Typ: handshake.TypeCertificate, IsClient: false, Epoch: 0, MessageSequence: 2, Data: []byte{0x02}},
				{Typ: handshake.TypeServerKeyExchange, IsClient: false, Epoch: 0, MessageSequence: 3, Data: []byte{0x03}},
				{Typ: handshake.TypeCertificateRequest, IsClient: false, Epoch: 0, MessageSequence: 4, Data: []byte{0x04}},
				{Typ: handshake.TypeServerHelloDone, IsClient: false, Epoch: 0, MessageSequence: 5, Data: []byte{0x05}},
				{Typ: handshake.TypeClientKeyExchange, IsClient: true, Epoch: 0, MessageSequence: 6, Data: []byte{0x06}},
				{Typ: handshake.TypeCertificateVerify, IsClient: true, Epoch: 0, MessageSequence: 7, Data: []byte{0x07}},
				{Typ: handshake.TypeFinished, IsClient: true, Epoch: 1, MessageSequence: 7, Data: []byte{0x08}},
				{Typ: handshake.TypeFinished, IsClient: false, Epoch: 1, MessageSequence: 7, Data: []byte{0x09}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
		{
			Name: "Handshake Ignores wrong epoch",
			Input: []dtlsflight.HandshakeCacheItem{
				{Typ: handshake.TypeClientHello, IsClient: true, Epoch: 0, MessageSequence: 0, Data: []byte{0x00}},
				{Typ: handshake.TypeServerHello, IsClient: false, Epoch: 0, MessageSequence: 1, Data: []byte{0x01}},
				{Typ: handshake.TypeCertificate, IsClient: false, Epoch: 0, MessageSequence: 2, Data: []byte{0x02}},
				{Typ: handshake.TypeServerKeyExchange, IsClient: false, Epoch: 0, MessageSequence: 3, Data: []byte{0x03}},
				{Typ: handshake.TypeCertificateRequest, IsClient: false, Epoch: 0, MessageSequence: 4, Data: []byte{0x04}},
				{Typ: handshake.TypeServerHelloDone, IsClient: false, Epoch: 0, MessageSequence: 5, Data: []byte{0x05}},
				{Typ: handshake.TypeClientKeyExchange, IsClient: true, Epoch: 0, MessageSequence: 6, Data: []byte{0x06}},
				{Typ: handshake.TypeCertificateVerify, IsClient: true, Epoch: 0, MessageSequence: 7, Data: []byte{0x07}},
				{Typ: handshake.TypeFinished, IsClient: true, Epoch: 0, MessageSequence: 7, Data: []byte{0xf0}},
				{Typ: handshake.TypeFinished, IsClient: false, Epoch: 0, MessageSequence: 7, Data: []byte{0xf1}},
				{Typ: handshake.TypeFinished, IsClient: true, Epoch: 1, MessageSequence: 7, Data: []byte{0x08}},
				{Typ: handshake.TypeFinished, IsClient: false, Epoch: 1, MessageSequence: 7, Data: []byte{0x09}},
				{Typ: handshake.TypeFinished, IsClient: true, Epoch: 0, MessageSequence: 7, Data: []byte{0xf0}},
				{Typ: handshake.TypeFinished, IsClient: false, Epoch: 0, MessageSequence: 7, Data: []byte{0xf1}},
			},
			Expected: []byte{0x57, 0x35, 0x5a, 0xc3, 0x30, 0x3c, 0x14, 0x8f, 0x11, 0xae, 0xf7, 0xcb, 0x17, 0x94, 0x56, 0xb9, 0x23, 0x2c, 0xde, 0x33, 0xa8, 0x18, 0xdf, 0xda, 0x2c, 0x2f, 0xcb, 0x93, 0x25, 0x74, 0x9a, 0x6b},
		},
	} {
		h := dtlsflight.NewCache()
		for _, i := range test.Input {
			h.Push(i.Data, i.Epoch, i.MessageSequence, i.Typ, i.IsClient)
		}

		cipherSuite := ciphersuite.ForID(cryptosuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
		verifyData, err := h.SessionHash(cipherSuite.HashFunc(), 0)
		assert.NoError(t, err)
		assert.Equal(t, test.Expected, verifyData, "handshakeCacheSessionHash")
	}
}
