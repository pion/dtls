// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package fragmentbuffer

import (
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFragmentBuffer(t *testing.T) {
	single := []byte{0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xfe, 0xff, 0x00}
	fragment := func(offset byte) []byte {
		return []byte{0x0b, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, offset, 0x00, 0x00, 0x05, offset, offset + 1, offset + 2, offset + 3, offset + 4}
	}
	fragments := [][]byte{fragment(0), fragment(5), fragment(10)}
	reassembled := [][]byte{{0x0b, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e}}
	for _, test := range []struct {
		Name     string
		In       [][]byte
		Expected [][]byte
		Epoch    uint64
	}{
		{
			Name: "Single Fragment", In: [][]byte{single}, Expected: [][]byte{single}, Epoch: 0,
		},
		{
			Name: "Single Fragment Epoch 3", In: [][]byte{single}, Expected: [][]byte{single}, Epoch: 3,
		},
		{
			Name: "Full Width Epoch", In: fragments, Expected: reassembled, Epoch: ^uint64(0),
		},
		{
			Name: "Multiple Fragments", In: fragments, Expected: reassembled, Epoch: 0,
		},
		{
			Name: "Multiple Unordered Fragments", In: [][]byte{fragments[0], fragments[2], fragments[1]}, Expected: reassembled, Epoch: 0,
		},
		{
			Name: "Multiple Handshakes in Single Fragment",
			In: [][]byte{
				{
					0x03, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01, /*handshake msg 1*/
					0x03, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01, /*handshake msg 2*/
					0x03, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01, /*handshake msg 3*/
				},
			},
			Expected: [][]byte{
				{0x03, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01},
				{0x03, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01},
				{0x03, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x01, 0x01},
			},
			Epoch: 0,
		},
		// Assert that a zero length fragment doesn't cause the fragmentBuffer to enter an infinite loop
		{Name: "Zero Length Fragment", In: [][]byte{{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}}, Expected: [][]byte{{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}}, Epoch: 0},
		// Not aligned fragments should not be reassembled
		{Name: "Not Aligned Fragments", In: [][]byte{{0x0b, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04}, {0x0b, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x05, 0x05, 0x06, 0x07, 0x08, 0x09}}, Expected: [][]byte{nil}, Epoch: 0},
	} {
		fragmentBuffer := New()
		for _, frag := range test.In {
			_, err := fragmentBuffer.Push(test.Epoch, frag)
			assert.NoError(t, err)
		}

		for _, expected := range test.Expected {
			out, epoch := fragmentBuffer.Pop()
			assert.Equalf(t, expected, out, "fragmentBuffer '%s' pop should return expected output", test.Name)
			assert.Equalf(t, test.Epoch, epoch, "fragmentBuffer returend wrong epoch")
		}

		frag, _ := fragmentBuffer.Pop()
		assert.Nilf(t, frag, "fragmentBuffer '%s' pop should return nil when no more fragments are available", test.Name)
	}
}

func TestFragmentBuffer_Overflow(t *testing.T) {
	fragmentBuffer := New()

	small := marshalHandshakeContent(t, handshake.Header{Type: handshake.TypeHelloVerifyRequest, Length: 3, FragmentLength: 3})
	_, err := fragmentBuffer.Push(0, small)
	require.NoError(t, err)

	large := marshalHandshakeContent(t, handshake.Header{Type: handshake.TypeCertificate, Length: fragmentBufferMaxSize, MessageSequence: 1, FragmentLength: fragmentBufferMaxSize})
	_, err = fragmentBuffer.Push(0, large)
	assert.ErrorIs(t, err, dtlserrors.ErrFragmentBufferOverflow,
		"Pushing a large buffer should return an overflow error")

	content, epoch := fragmentBuffer.Pop()
	assert.Equal(t, small, content)
	assert.Equal(t, uint64(0), epoch)
	content, _ = fragmentBuffer.Pop()
	assert.Nil(t, content)
}

func TestFragmentBufferDuplicateBatch(t *testing.T) {
	buffer := New()
	var batch []byte
	for offset := range uint32(990) {
		batch = append(batch, marshalHandshakeContent(t, handshake.Header{
			Type: handshake.TypeCertificate, Length: 1000, FragmentOffset: offset, FragmentLength: 1,
		})...)
	}
	_, err := buffer.Push(0, batch)
	require.NoError(t, err)
	_, err = buffer.Push(0, batch)
	require.NoError(t, err)
	assert.Equal(t, 990, buffer.totalFragmentCount)
	assert.Equal(t, 990, buffer.totalBufferSize)
	batch[len(batch)-1] ^= 1
	_, err = buffer.Push(0, batch)
	assert.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
}

func clientHelloFragments(t *testing.T, body []byte) func(uint32, uint32) []byte {
	t.Helper()

	return func(start, end uint32) []byte {
		t.Helper()
		header := handshake.Header{
			Type:            handshake.TypeClientHello,
			MessageSequence: 1,
			Length:          uint32(len(body)), //nolint:gosec // Test messages fit in 24 bits.
			FragmentOffset:  start,
			FragmentLength:  end - start,
		}
		raw, err := header.Marshal()
		require.NoError(t, err)

		return append(raw, body[start:end]...)
	}
}

func TestFragmentBufferRefragmentedClientHello(t *testing.T) {
	// The original [0, 1383) fragment was lost. The retransmission uses
	// smaller fragments, with the last one covering the original tail.
	buffer := New()
	buffer.AdvanceTo(1)
	body := make([]byte, 1409)
	for i := range body {
		body[i] = byte(i % 251) //nolint:gosec // Bounded by the modulus.
	}
	fragment := clientHelloFragments(t, body)
	for _, content := range [][]byte{fragment(1383, 1409), fragment(1383, 1409), fragment(0, 1163)} {
		_, err := buffer.Push(0, content)
		require.NoError(t, err)
		message, _ := buffer.Pop()
		require.Nil(t, message)
	}
	assert.Equal(t, 1189, buffer.size())
	_, err := buffer.Push(0, fragment(1163, 1409))
	require.NoError(t, err)
	assert.Equal(t, 1409, buffer.size())
	assert.Equal(t, 2, buffer.totalFragmentCount)
	message, _ := buffer.Pop()
	assert.Equal(t, fragment(0, 1409), message)
	assert.Zero(t, buffer.size())
	assert.Zero(t, buffer.totalFragmentCount)
}

func TestFragmentBufferOverlappingRanges(t *testing.T) {
	body := []byte("0123456789")
	fragment := clientHelloFragments(t, body)
	for _, test := range []struct {
		name    string
		initial []byte
		retry   []byte
		covered int
	}{
		{
			name:    "overlap hides a gap despite lengths summing to ten",
			initial: append(fragment(0, 5), fragment(3, 8)...),
			retry:   fragment(5, 10),
			covered: 8,
		},
		{
			name:    "longer fragment at the same offset",
			initial: fragment(0, 4),
			retry:   append(fragment(0, 2), fragment(0, 10)...),
			covered: 4,
		},
		{
			name:    "partial overlap at both edges covers a middle range",
			initial: append(append(fragment(7, 10), fragment(4, 6)...), fragment(0, 3)...),
			retry:   fragment(1, 9),
			covered: 8,
		},
		{
			name:    "two replacements in one record",
			initial: append(fragment(1, 3), fragment(7, 9)...),
			retry:   append(fragment(4, 10), fragment(0, 5)...),
			covered: 4,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := New()
			buffer.AdvanceTo(1)
			_, err := buffer.Push(7, test.initial)
			require.NoError(t, err)
			assert.Equal(t, test.covered, buffer.size())
			message, _ := buffer.Pop()
			require.Nil(t, message)

			_, err = buffer.Push(7, test.retry)
			require.NoError(t, err)
			count := buffer.totalFragmentCount
			_, err = buffer.Push(7, fragment(1, 9))
			require.NoError(t, err)
			assert.Equal(t, count, buffer.totalFragmentCount)
			assert.Equal(t, len(body), buffer.size())
			message, epoch := buffer.Pop()
			assert.Equal(t, fragment(0, 10), message)
			assert.Equal(t, uint64(7), epoch)
			assert.Zero(t, buffer.size())
			assert.Zero(t, buffer.totalFragmentCount)
		})
	}
}

func TestFragmentBufferCachedNeighbors(t *testing.T) {
	buffer := New()
	header := func(offset, length uint32) handshake.Header {
		return handshake.Header{Type: handshake.TypeCertificate, Length: 10, FragmentOffset: offset, FragmentLength: length}
	}
	_, err := buffer.Push(0, marshalHandshakeContent(t, header(6, 2), header(2, 2)))
	require.NoError(t, err)
	for _, candidate := range []handshake.Header{header(0, 3), header(3, 2), header(4, 3)} {
		content := marshalHandshakeContent(t, candidate)
		for i := handshake.HeaderLength; i < len(content); i++ {
			content[i] = 1
		}
		_, err = buffer.Push(0, content)
		require.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
		assert.Equal(t, 2, buffer.totalFragmentCount)
		assert.Equal(t, 4, buffer.size())
	}
	_, err = buffer.Push(0, marshalHandshakeContent(t, header(8, 2), header(0, 2), header(4, 2)))
	require.NoError(t, err)
	assert.Equal(t, 5, buffer.totalFragmentCount)
	content, _ := buffer.Pop()
	assert.Equal(t, marshalHandshakeContent(t, header(0, 10)), content)
}

func TestFragmentBuffer_TooSmall(t *testing.T) {
	fragmentBuffer := New()

	_, err := fragmentBuffer.Push(0, []byte{0x03, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xfe, 0xff, 0x00})
	assert.ErrorIs(t, err, dtlserrors.ErrBufferTooSmall, "Pushing a buffer that is smaller than fragment length should return an error")
}

func TestFragmentBuffer_UnmarshalInvalidHandshake(t *testing.T) {
	fragmentBuffer := New()

	_, err := fragmentBuffer.Push(0, []byte{0x03})
	assert.Error(t, err, "Pushing a buffer with partial handshake header should return an error")
}

func TestFragmentBuffer_InvalidBatchDoesNotCommit(t *testing.T) {
	fragmentBuffer := New()
	valid := marshalHandshakeContent(t, handshake.Header{
		Type:           handshake.TypeCertificate,
		Length:         1,
		FragmentLength: 1,
	})
	batch := append(append([]byte{}, valid...), 0x03)

	_, err := fragmentBuffer.Push(0, batch)
	require.Error(t, err)
	assert.Empty(t, fragmentBuffer.cache)
	assert.Zero(t, fragmentBuffer.totalBufferSize)
	assert.Zero(t, fragmentBuffer.totalFragmentCount)
}

func TestFragmentBuffer_InvalidFragmentDoesNotMutateCache(t *testing.T) {
	baseHeader := handshake.Header{
		Type:           handshake.TypeCertificate,
		Length:         4,
		FragmentLength: 2,
	}
	completionHeader := baseHeader
	completionHeader.FragmentOffset = 2

	tests := []struct {
		name      string
		epoch     uint64
		header    handshake.Header
		alterData bool
	}{
		{
			name:   "cross epoch",
			epoch:  8,
			header: completionHeader,
		},
		{
			name:   "same low epoch bits",
			epoch:  1<<32 + 7,
			header: completionHeader,
		},
		{
			name:  "type mismatch",
			epoch: 7,
			header: func() handshake.Header {
				header := completionHeader
				header.Type = handshake.TypeClientHello

				return header
			}(),
		},
		{
			name:  "length mismatch",
			epoch: 7,
			header: func() handshake.Header {
				header := completionHeader
				header.Length = 5

				return header
			}(),
		},
		{
			name:  "out of bounds",
			epoch: 7,
			header: func() handshake.Header {
				header := completionHeader
				header.FragmentOffset = 3

				return header
			}(),
		},
		{
			name:      "conflicting overlap",
			epoch:     7,
			alterData: true,
			header: func() handshake.Header {
				header := completionHeader
				header.FragmentOffset = 1

				return header
			}(),
		},
		{
			name:      "conflicting duplicate",
			epoch:     7,
			header:    baseHeader,
			alterData: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fragmentBuffer := New()
			base := marshalHandshakeContent(t, baseHeader)
			_, err := fragmentBuffer.Push(7, base)
			require.NoError(t, err)

			candidate := marshalHandshakeContent(t, test.header)
			if test.alterData {
				candidate[handshake.HeaderLength] = 1
			}
			_, err = fragmentBuffer.Push(test.epoch, candidate)
			assert.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
			assert.Equal(t, 2, fragmentBuffer.totalBufferSize)
			assert.Equal(t, 1, fragmentBuffer.totalFragmentCount)
			require.Len(t, fragmentBuffer.cache, 1)
			assert.Equal(t, base[handshake.HeaderLength:], fragmentBuffer.cache[0].ranges[0].data)

			_, err = fragmentBuffer.Push(7, marshalHandshakeContent(t, completionHeader))
			require.NoError(t, err)
			content, epoch := fragmentBuffer.Pop()
			expectedHeader := baseHeader
			expectedHeader.FragmentLength = expectedHeader.Length
			assert.Equal(t, marshalHandshakeContent(t, expectedHeader), content)
			assert.Equal(t, uint64(7), epoch)
		})
	}
}

func TestFragmentBuffer_InvalidMetadataWithinBatchDoesNotCommit(t *testing.T) {
	fragmentBuffer := New()
	first := handshake.Header{
		Type:           handshake.TypeCertificate,
		Length:         4,
		FragmentLength: 2,
	}
	second := first
	second.Type = handshake.TypeClientHello
	second.FragmentOffset = 2

	_, err := fragmentBuffer.Push(7, marshalHandshakeContent(t, first, second))
	assert.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
	assert.Empty(t, fragmentBuffer.cache)
	assert.Zero(t, fragmentBuffer.totalBufferSize)
	assert.Zero(t, fragmentBuffer.totalFragmentCount)
}

func TestFragmentBuffer_ConflictingOverlapWithinBatchDoesNotCommit(t *testing.T) {
	buffer := New()
	fragment := clientHelloFragments(t, []byte("0123456789"))
	// The last fragment conflicts with the first, but not its immediate neighbor.
	batch := append(fragment(0, 8), fragment(2, 3)...)
	conflict := fragment(6, 10)
	conflict[handshake.HeaderLength] ^= 1
	_, err := buffer.Push(7, append(batch, conflict...))
	assert.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
	assert.Empty(t, buffer.cache)
	assert.Zero(t, buffer.size())
	assert.Zero(t, buffer.totalFragmentCount)
}

func TestFragmentBufferConflictingCachedOverlap(t *testing.T) {
	buffer := New()
	fragment := clientHelloFragments(t, []byte("0123456789"))
	_, err := buffer.Push(7, append(fragment(2, 4), fragment(7, 9)...))
	require.NoError(t, err)

	// A conflict in the second cached range must also roll back the first
	// fragment of this record.
	conflict := fragment(2, 9)
	conflict[len(conflict)-1] ^= 1
	_, err = buffer.Push(7, append(fragment(0, 2), conflict...))
	require.ErrorIs(t, err, dtlserrors.ErrInvalidPacket)
	assert.Equal(t, 4, buffer.size())
	assert.Equal(t, 2, buffer.totalFragmentCount)

	_, err = buffer.Push(7, fragment(2, 10))
	require.NoError(t, err)
	assert.Equal(t, 8, buffer.size())
	assert.Equal(t, 1, buffer.totalFragmentCount)
	buffer.AdvanceTo(2)
	assert.Zero(t, buffer.size())
	assert.Zero(t, buffer.totalFragmentCount)
}

func TestFragmentBufferOverlapAtSizeLimit(t *testing.T) {
	buffer := New()
	fragment := clientHelloFragments(t, make([]byte, fragmentBufferMaxSize))
	_, err := buffer.Push(0, fragment(0, fragmentBufferMaxSize-2))
	require.NoError(t, err)

	// Only one byte of this retransmission is new.
	_, err = buffer.Push(0, fragment(fragmentBufferMaxSize-4, fragmentBufferMaxSize-1))
	require.NoError(t, err)
	assert.Equal(t, fragmentBufferMaxSize-1, buffer.size())
	_, err = buffer.Push(0, fragment(fragmentBufferMaxSize-4, fragmentBufferMaxSize))
	require.ErrorIs(t, err, dtlserrors.ErrFragmentBufferOverflow)
	assert.Equal(t, fragmentBufferMaxSize-1, buffer.size())
	assert.Equal(t, 2, buffer.totalFragmentCount)
}

func TestFragmentBufferEmptyFragmentCoverage(t *testing.T) {
	fragment := clientHelloFragments(t, []byte("012345"))
	for _, test := range []struct {
		name   string
		offset uint32
		count  int
	}{
		{"at range end", 2, 1},
		{"in gap", 3, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			empty := fragment(test.offset, test.offset)
			for _, records := range [][][]byte{
				{append(fragment(0, 2), empty...)},
				{fragment(0, 2), empty},
			} {
				buffer := New()
				for _, record := range records {
					_, err := buffer.Push(0, record)
					require.NoError(t, err)
				}
				assert.Equal(t, test.count, buffer.totalFragmentCount)
				assert.Equal(t, 2, buffer.size())
			}
		})
	}
}

func TestFragmentBuffer_ExactDuplicateDoesNotConsumeResources(t *testing.T) {
	fragmentBuffer := New()
	headers := make([]handshake.Header, fragmentBufferMaxCount)
	for i := range headers {
		headers[i] = handshake.Header{
			Type:            handshake.TypeCertificate,
			MessageSequence: uint16(i), //nolint:gosec // The test count is bounded to 1000.
		}
	}
	content := marshalHandshakeContent(t, headers...)

	_, err := fragmentBuffer.Push(7, content)
	require.NoError(t, err)
	assert.Equal(t, fragmentBufferMaxCount, fragmentBuffer.totalFragmentCount)
	assert.Zero(t, fragmentBuffer.totalBufferSize)

	result, err := fragmentBuffer.Push(7, marshalHandshakeContent(t, headers[0]))
	require.NoError(t, err)
	assert.Equal(t, PushResult{}, result)
	assert.Equal(t, fragmentBufferMaxCount, fragmentBuffer.totalFragmentCount)
	assert.Zero(t, fragmentBuffer.totalBufferSize)
}

func TestFragmentBuffer_CountOverflowDoesNotCommit(t *testing.T) {
	for _, test := range []struct {
		name   string
		length uint32
	}{
		{"empty message", 0},
		{"empty fragment of nonempty message", 100},
	} {
		t.Run(test.name, func(t *testing.T) {
			buffer := New()
			headers := make([]handshake.Header, fragmentBufferMaxCount+1)
			for i := range headers {
				headers[i] = handshake.Header{
					Type:            handshake.TypeCertificate,
					MessageSequence: uint16(i), //nolint:gosec // The test count is bounded to 1001.
					Length:          test.length,
				}
			}

			// A single overflowing record must be rejected in full.
			_, err := buffer.Push(0, marshalHandshakeContent(t, headers...))
			require.ErrorIs(t, err, dtlserrors.ErrFragmentBufferOverflow)
			assert.Empty(t, buffer.cache)
			assert.Zero(t, buffer.size())
			assert.Zero(t, buffer.totalFragmentCount)

			// In separate records, only the last one exceeds the limit.
			for _, header := range headers[:fragmentBufferMaxCount] {
				_, err = buffer.Push(0, marshalHandshakeContent(t, header))
				require.NoError(t, err)
			}
			_, err = buffer.Push(0, marshalHandshakeContent(t, headers[fragmentBufferMaxCount]))
			require.ErrorIs(t, err, dtlserrors.ErrFragmentBufferOverflow)
			assert.Len(t, buffer.cache, fragmentBufferMaxCount)
			assert.Equal(t, fragmentBufferMaxCount, buffer.totalFragmentCount)
			assert.Zero(t, buffer.size())
			for _, message := range buffer.cache {
				require.Len(t, message.ranges, 1)
				require.Nil(t, message.ranges[0].data)
			}
		})
	}
}

func TestFragmentBuffer_ClonesRetainedPayload(t *testing.T) {
	fragmentBuffer := New()
	content := marshalHandshakeContent(t, handshake.Header{
		Type:           handshake.TypeCertificate,
		Length:         1,
		FragmentLength: 1,
	})
	content[len(content)-1] = 0xaa
	expected := append([]byte{}, content...)

	_, err := fragmentBuffer.Push(7, content)
	require.NoError(t, err)
	content[len(content)-1] = 0xbb

	actual, epoch := fragmentBuffer.Pop()
	assert.Equal(t, expected, actual)
	assert.Equal(t, uint64(7), epoch)
}

func TestFragmentBuffer_RetransmitDetection(t *testing.T) {
	first := handshake.Header{Type: handshake.TypeCertificate, Length: 3, FragmentLength: 1}
	middle, last, whole, current := first, first, first, first
	middle.FragmentOffset, last.FragmentOffset = 1, 2
	whole.Length, current.MessageSequence = 1, 1
	start := PushResult{IsRetransmit: true, IsRetransmitStart: true}
	continuation := PushResult{IsRetransmit: true}
	tests := []struct {
		name     string
		headers  []handshake.Header
		expected PushResult
	}{
		{"old first fragment", []handshake.Header{first}, start},
		{"old middle fragment", []handshake.Header{middle}, continuation},
		{"old last fragment", []handshake.Header{last}, continuation},
		{"old unfragmented message", []handshake.Header{whole}, start},
		{"old first followed by old last", []handshake.Header{first, last}, start},
		{"old first followed by current", []handshake.Header{first, current}, start},
		{"old last followed by current", []handshake.Header{last, current}, continuation},
		{"current fragment", []handshake.Header{current}, PushResult{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fragmentBuffer := New()
			fragmentBuffer.AdvanceTo(1)

			result, err := fragmentBuffer.Push(0, marshalHandshakeContent(t, test.headers...))
			require.NoError(t, err)
			assert.Equal(t, test.expected, result)
		})
	}
}

func marshalHandshakeContent(t *testing.T, headers ...handshake.Header) []byte {
	t.Helper()

	var content []byte
	for i := range headers {
		rawHeader, err := headers[i].Marshal()
		require.NoError(t, err)
		content = append(content, rawHeader...)
		content = append(content, make([]byte, headers[i].FragmentLength)...)
	}

	return content
}
