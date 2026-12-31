// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

// Package fragmentbuffer reassembles fragmented DTLS handshake messages.
package fragmentbuffer

import (
	"bytes"
	"math"
	"slices"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
)

const (
	// 2 megabytes.
	fragmentBufferMaxSize  = 2000000
	fragmentBufferMaxCount = 1000
)

type fragmentRange struct {
	offset int
	data   []byte
}

func (r fragmentRange) end() int {
	return r.offset + len(r.data)
}

func (r fragmentRange) matches(other fragmentRange) bool {
	start, end := max(r.offset, other.offset), min(r.end(), other.end())

	return start >= end || bytes.Equal(r.data[start-r.offset:end-r.offset], other.data[start-other.offset:end-other.offset])
}

type parsedFragment struct {
	header handshake.Header
	fragmentRange

	// On commit this fragment replaces cached ranges [first,last).
	first, last int
	addedBytes  int
}

// Retransmissions may use different fragment boundaries (RFC 9147 Section 5.5
// and RFC 6347 Section 4.2.3). Store sorted, disjoint ranges so the number of
// bytes retained is exactly the number of message bytes covered.
type fragments struct {
	header  handshake.Header
	epoch   uint64
	ranges  []fragmentRange
	covered int
}

// FragmentBuffer stores and reassembles fragmented DTLS handshake messages.
type FragmentBuffer struct {
	cache map[uint16]*fragments

	currentMessageSequenceNumber uint16
	sequenceExhausted            bool
	minEpoch                     uint64

	totalBufferSize    int
	totalFragmentCount int
}

// New creates an empty FragmentBuffer.
func New() *FragmentBuffer {
	return &FragmentBuffer{cache: map[uint16]*fragments{}}
}

// current total size of buffer.
func (f *FragmentBuffer) size() int {
	return f.totalBufferSize
}

// AdvanceTo discards fragments for message sequences before messageSequence.
func (f *FragmentBuffer) AdvanceTo(messageSequence uint16) {
	if f.sequenceExhausted || messageSequence <= f.currentMessageSequenceNumber {
		return
	}

	for cachedSequence := range f.cache {
		if cachedSequence < messageSequence {
			f.discard(cachedSequence)
		}
	}

	f.currentMessageSequenceNumber = messageSequence
}

// AdvanceEpoch discards speculative fragments from earlier epochs and
// accepts only retransmissions from those epochs going forward.
func (f *FragmentBuffer) AdvanceEpoch(epoch uint64) {
	f.minEpoch = max(f.minEpoch, epoch)
	for sequence, message := range f.cache {
		if message.epoch < f.minEpoch {
			f.discard(sequence)
		}
	}
}

func (f *FragmentBuffer) discard(sequence uint16) {
	message := f.cache[sequence]
	f.totalBufferSize -= message.covered
	f.totalFragmentCount -= len(message.ranges)
	delete(f.cache, sequence)
}

func (f *FragmentBuffer) isRetransmit(sequence uint16) bool {
	return f.sequenceExhausted || sequence < f.currentMessageSequenceNumber
}

// PushResult identifies retransmitted messages among the received fragments.
type PushResult struct {
	IsRetransmit bool
	// IsRetransmitStart reports an old message's offset-zero fragment.
	IsRetransmitStart bool
}

// Push validates and adds handshake fragments from content to the buffer.
// content starts with a handshake header.
func (f *FragmentBuffer) Push(epoch uint64, content []byte) (PushResult, error) {
	parsed, err := parseFragments(content)
	if err != nil {
		return PushResult{}, err
	}

	// Stage replacements against the original cache. An invalid fragment or
	// overflow anywhere in the record must leave every message unchanged.
	var result PushResult
	updates := parsed[:0]
	size, count := f.size(), f.totalFragmentCount
	for _, candidate := range parsed {
		sequence := candidate.header.MessageSequence
		if f.isRetransmit(sequence) {
			result.IsRetransmit = true
			result.IsRetransmitStart = result.IsRetransmitStart || candidate.offset == 0

			continue
		}
		if epoch < f.minEpoch {
			return PushResult{}, dtlserrors.ErrInvalidEpoch
		}

		keep, err := candidate.prepare(f.cache[sequence], epoch)
		if err != nil {
			return PushResult{}, err
		}
		if !keep {
			continue
		}
		size += candidate.addedBytes
		count += 1 - (candidate.last - candidate.first)
		updates = append(updates, candidate)
	}
	if size >= fragmentBufferMaxSize || count > fragmentBufferMaxCount {
		return PushResult{}, dtlserrors.ErrFragmentBufferOverflow
	}

	f.commitFragments(epoch, updates)
	f.totalBufferSize, f.totalFragmentCount = size, count

	return result, nil
}

func parseFragments(content []byte) ([]parsedFragment, error) {
	parsed := make([]parsedFragment, 0)
	for remaining := content; len(remaining) != 0; {
		var header handshake.Header
		if err := header.Unmarshal(remaining); err != nil {
			return nil, err
		}

		end := handshake.HeaderLength + int(header.FragmentLength)
		if end > len(remaining) {
			return nil, dtlserrors.ErrBufferTooSmall
		}
		if header.FragmentOffset > header.Length || header.FragmentLength > header.Length-header.FragmentOffset {
			return nil, dtlserrors.ErrInvalidPacket
		}
		payload := fragmentRange{offset: int(header.FragmentOffset)}
		if header.FragmentLength != 0 {
			payload.data = remaining[handshake.HeaderLength:end]
		}
		// All fragments of a message must agree on its reassembled header.
		header.FragmentOffset, header.FragmentLength = 0, header.Length
		parsed = append(parsed, parsedFragment{header: header, fragmentRange: payload})
		remaining = remaining[end:]
	}

	return normalizeFragments(parsed)
}

// normalizeFragments checks overlaps within the record and leaves disjoint ranges.
// If the previous fragment contains the candidate, drop the candidate without
// trimming the previous fragment so it can still check later overlaps.
func normalizeFragments(parsed []parsedFragment) ([]parsedFragment, error) {
	slices.SortFunc(parsed, func(a, b parsedFragment) int {
		if a.header.MessageSequence != b.header.MessageSequence {
			return int(a.header.MessageSequence) - int(b.header.MessageSequence)
		}
		if a.offset != b.offset {
			return a.offset - b.offset
		}

		return len(b.data) - len(a.data)
	})

	ranges := parsed[:0]
	for _, candidate := range parsed {
		if len(ranges) != 0 && ranges[len(ranges)-1].header.MessageSequence == candidate.header.MessageSequence {
			previous := &ranges[len(ranges)-1]
			if previous.header != candidate.header || !previous.matches(candidate.fragmentRange) {
				return nil, dtlserrors.ErrInvalidPacket
			}
			if previous.end() >= candidate.end() {
				continue
			}
			if previous.end() > candidate.offset {
				previous.data = previous.data[:candidate.offset-previous.offset]
			}
		}
		ranges = append(ranges, candidate)
	}

	return ranges, nil
}

// prepare checks the cached message and reports whether to retain the fragment.
func (p *parsedFragment) prepare(cached *fragments, epoch uint64) (bool, error) {
	p.addedBytes = len(p.data)
	if cached == nil {
		return true, nil
	}
	if cached.epoch != epoch || cached.header != p.header {
		return false, dtlserrors.ErrInvalidPacket
	}

	ranges := cached.ranges
	p.first, _ = slices.BinarySearchFunc(ranges, p.offset, func(r fragmentRange, offset int) int {
		return r.end() - offset
	})
	p.last = p.first
	// Empty fragments still consume a slot unless their offset is covered.
	if len(p.data) == 0 {
		return p.first == len(ranges) || ranges[p.first].offset > p.offset, nil
	}

	if err := p.trimOverlaps(ranges[p.first:]); err != nil {
		return false, err
	}

	return p.addedBytes > 0, nil
}

// Compare every overlapping byte. Trim the incoming range at either edge
// and replace any cached ranges fully contained between those edges.
func (p *parsedFragment) trimOverlaps(ranges []fragmentRange) error {
	for _, existing := range ranges {
		if existing.offset >= p.end() {
			break
		}
		if !p.matches(existing) {
			return dtlserrors.ErrInvalidPacket
		}

		start, end := max(p.offset, existing.offset), min(p.end(), existing.end())
		p.addedBytes -= end - start
		switch {
		case existing.offset < p.offset:
			p.data = p.data[end-p.offset:]
			p.offset = end
			p.first++
			p.last++
		case existing.end() > p.end():
			p.data = p.data[:start-p.offset]

			return nil
		default:
			p.last++
		}
	}

	return nil
}

func (f *FragmentBuffer) commitFragments(epoch uint64, updates []parsedFragment) {
	for len(updates) != 0 {
		header := updates[0].header
		message := f.cache[header.MessageSequence]
		if message == nil {
			message = &fragments{header: header, epoch: epoch}
			f.cache[header.MessageSequence] = message
		}

		// Replace only the affected span, keeping cached ranges between updates.
		first := updates[0].first
		last := first
		var merged []fragmentRange
		for len(updates) != 0 && updates[0].header == header {
			change := updates[0]
			merged = append(merged, message.ranges[last:change.first]...)
			merged = append(merged, fragmentRange{offset: change.offset, data: bytes.Clone(change.data)})
			message.covered += change.addedBytes
			last = change.last
			updates = updates[1:]
		}
		message.ranges = slices.Replace(message.ranges, first, last, merged...)
	}
}

// Pop returns the next complete handshake message and its record epoch.
func (f *FragmentBuffer) Pop() (content []byte, epoch uint64) {
	if f.sequenceExhausted {
		return nil, 0
	}

	frags := f.cache[f.currentMessageSequenceNumber]
	if frags == nil || frags.covered != int(frags.header.Length) {
		return nil, 0
	}

	content = make([]byte, handshake.HeaderLength, handshake.HeaderLength+frags.covered)
	_, _ = frags.header.MarshalTo(content)
	for _, frag := range frags.ranges {
		content = append(content, frag.data...)
	}

	f.discard(f.currentMessageSequenceNumber)
	// Deliver the final sequence once, then treat all further input as old.
	// Wrapping would let new content reuse an authenticated message sequence.
	if f.currentMessageSequenceNumber == math.MaxUint16 {
		f.sequenceExhausted = true
	} else {
		f.currentMessageSequenceNumber++
	}

	return content, frags.epoch
}
