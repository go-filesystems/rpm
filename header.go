// SPDX-License-Identifier: BSD-3-Clause

package rpm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

// headerMagic is the three bytes each of the two header structures begins with.
// There is no fourth byte: the version is a separate u8 immediately after it,
// which is why this is a 3-byte magic and not a 4-byte one.
var headerMagic = [3]byte{0x8E, 0xAD, 0xE8}

// headerPrefix is magic(3) + version(1) + reserved(4) + nindex(4) + hsize(4).
const headerPrefix = 16

// indexEntrySize is the width of one index entry: tag, type, offset, count,
// each a big-endian u32.
const indexEntrySize = 16

// maxIndex and maxData bound what this reader will allocate for one header
// before deciding the counts are not credible. They are rpm's own limits, read from
// its source (lib/header.cc: HEADER_TAGS_MAX 0x0000ffff, HEADER_DATA_MAX
// 0x0fffffff, enforced on a header's counts by hdrblobInit): a header rpm itself
// refuses is refused here, and nothing rpm accepts is.
//
// They used to be 1<<20 and 1<<28, "generous against" those. The generosity cost
// 16 times the entries rpm allows, each of which is a map slot.
const (
	maxIndex = 0xffff
	maxData  = 0x0fffffff
)

// maxValues bounds Count for every entry type whose accessor builds a slice:
// Ints widens each value to 8 bytes (an INT8 entry is 8x its stored size) and
// Strings builds a 16-byte string header per NUL-terminated string (up to 16x).
// Under maxData alone one accessor call on a crafted 256 MiB package could take
// 2 to 4 GiB (audit 2026-12-11, RPM-1). A header with an entry above this is
// refused whole, like any other impossible entry. 1 Mi values is about ten
// times the largest file list of any distribution package (a few 100 000 files)
// and costs at most 16 MiB to materialise. BIN is exempt: Bytes aliases the
// store and builds nothing.
const maxValues = 1 << 20

// Type is an index entry's value type, as stored in the entry's second u32.
type Type uint32

// The ten index types. RPM has never added an eleventh.
const (
	TypeNull Type = iota
	TypeChar
	TypeInt8
	TypeInt16
	TypeInt32
	TypeInt64
	TypeString
	TypeBin
	TypeStringArray
	TypeI18NString
)

// Entry is one 16-byte index entry: which tag, of what type, where in the
// header's data store, and how many of them.
type Entry struct {
	Tag    uint32
	Type   Type
	Offset uint32
	Count  uint32
}

// Header is one of an RPM's two header structures: the signature, or the header
// proper. Both have exactly this shape, which is why one parser reads both.
//
// The data store is held whole. A header is at most a few kilobytes -- the
// largest in this repository's witnesses is 4.8 KiB -- so copying it once buys
// accessors that cannot fail and need no io.ReaderAt of their own.
type Header struct {
	Version uint8
	// Entries are in the order the file lists them, which is rpm's own tag
	// order and is therefore sorted ascending in every package measured.
	// Nothing here relies on that.
	Entries []Entry

	// Offset is where this header's magic sits in the file, and End is the
	// first byte after its data store -- BEFORE any alignment padding. The
	// padding is the caller's business because only the signature header has
	// it; see nextHeaderOffset.
	Offset, End int64

	byTag map[uint32]Entry
	data  []byte

	// scan is what is left of the budget of bytes check() may walk across all the
	// entries together; see check.
	scan int64
}

// readHeader parses the header structure whose magic sits at off.
func readHeader(r io.ReaderAt, size, off int64, what string) (*Header, error) {
	if off < 0 || off+headerPrefix > size {
		return nil, fmt.Errorf("rpm: the %s header would start at %d of %d bytes: %w",
			what, off, size, ErrCorrupt)
	}
	var pre [headerPrefix]byte
	if _, err := r.ReadAt(pre[:], off); err != nil {
		return nil, fmt.Errorf("rpm: reading the %s header at %d: %w", what, off, err)
	}
	if [3]byte(pre[0:3]) != headerMagic {
		// ⛔ THE MESSAGE NAMES WHICH HEADER, and that is not decoration.
		// The single most likely cause of this error is the 8-byte padding
		// after the signature header's data: skip it and the *header* magic
		// is missing, apply it where it does not belong and the *signature*
		// magic is. Which of the two is named tells those apart at a glance.
		return nil, fmt.Errorf("rpm: %s header magic at %d is %#x, want %#x: %w",
			what, off, pre[0:3], headerMagic[:], ErrCorrupt)
	}
	nindex := binary.BigEndian.Uint32(pre[8:12])
	hsize := binary.BigEndian.Uint32(pre[12:16])
	if nindex > maxIndex || hsize > maxData {
		return nil, fmt.Errorf("rpm: %s header claims %d entries and %d data bytes: %w",
			what, nindex, hsize, ErrCorrupt)
	}
	idxLen := int64(nindex) * indexEntrySize
	end := off + headerPrefix + idxLen + int64(hsize)
	if end > size {
		return nil, fmt.Errorf(
			"rpm: %s header ends at %d, past the %d bytes of the file: %w",
			what, end, size, ErrCorrupt)
	}
	body := make([]byte, idxLen+int64(hsize))
	if _, err := r.ReadAt(body, off+headerPrefix); err != nil {
		return nil, fmt.Errorf("rpm: reading the %s header body at %d: %w", what, off, err)
	}
	h := &Header{
		Version: pre[3],
		Entries: make([]Entry, 0, nindex),
		Offset:  off,
		End:     end,
		byTag:   make(map[uint32]Entry, nindex),
		data:    body[idxLen:],
	}
	// ⛔ rpm requires one entry's data not to overlap the previous entry's
	// (hdrblobVerifyInfo: "Previous data must not overlap"), so the strings of all
	// the entries together cannot span more than the data store. This reader does
	// not enforce the ordering -- it never relied on it -- and without it each
	// entry could count the same strings again: 65 535 string arrays of 100 million
	// empty strings over one 100 MB store is 6.5 trillion steps from a 100 MB file.
	// So the TOTAL walked is capped at a small multiple of the store instead.
	h.scan = 2 * int64(len(h.data))
	for i := range int64(nindex) {
		raw := body[i*indexEntrySize:]
		e := Entry{
			// ⛔ BIG-ENDIAN, all four fields, in a format whose
			// overwhelming majority of readers and writers are
			// little-endian machines. Reading these with
			// binary.LittleEndian does not fail here: it yields a tag
			// of 0xE8030000 for NAME and an offset in the hundreds of
			// millions, so the failure surfaces as "tag 1000 is not in
			// this header" -- a missing name, not a byte-order fault.
			Tag:    binary.BigEndian.Uint32(raw[0:4]),
			Type:   Type(binary.BigEndian.Uint32(raw[4:8])),
			Offset: binary.BigEndian.Uint32(raw[8:12]),
			Count:  binary.BigEndian.Uint32(raw[12:16]),
		}
		if err := h.check(e, what); err != nil {
			return nil, err
		}
		h.Entries = append(h.Entries, e)
		// First writing wins. rpm does not emit a tag twice; if one ever
		// does, the first is what rpmlib's own binary search finds.
		if _, dup := h.byTag[e.Tag]; !dup {
			h.byTag[e.Tag] = e
		}
	}
	return h, nil
}

// check proves an entry's value lies inside the data store, so that every
// accessor below can be total.
//
// Validating here rather than in the accessors is a deliberate trade: a header
// with one impossible entry is refused whole, instead of answering "" for that
// tag and leaving the caller to wonder whether the tag was absent or the file
// was broken. Absent and broken are different answers and only one of them
// deserves silence.
func (h *Header) check(e Entry, what string) error {
	fail := func(why string) error {
		return fmt.Errorf("rpm: %s header tag %d (type %d, offset %d, count %d) %s: %w",
			what, e.Tag, e.Type, e.Offset, e.Count, why, ErrCorrupt)
	}
	if int64(e.Offset) > int64(len(h.data)) {
		return fail("starts past the data store")
	}
	// Corrupt is decided first: only an entry that is well-formed can be
	// declined for its size.
	if err := h.extent(e, fail); err != nil {
		return err
	}
	if e.Count > maxValues && e.Type != TypeBin && e.Type != TypeNull {
		// This reader's own policy, stricter than rpm: a well-formed package
		// declined, so ErrTooLarge and not ErrCorrupt.
		return fmt.Errorf("rpm: %s header tag %d (type %d, count %d) has more than %d values: %w",
			what, e.Tag, e.Type, e.Count, maxValues, ErrTooLarge)
	}
	return nil
}

// extent proves the entry's values lie inside the data store and are well formed.
func (h *Header) extent(e Entry, fail func(string) error) error {
	rest := h.data[e.Offset:]
	switch e.Type {
	case TypeNull:
		return nil
	case TypeChar, TypeInt8, TypeBin:
		return fixedExtent(e, rest, 1, fail)
	case TypeInt16:
		return fixedExtent(e, rest, 2, fail)
	case TypeInt32:
		return fixedExtent(e, rest, 4, fail)
	case TypeInt64:
		return fixedExtent(e, rest, 8, fail)
	case TypeString, TypeI18NString, TypeStringArray:
		// A string's length is not in the entry: it is however far away
		// the next NUL is. Count says how MANY strings follow, one after
		// another, and a string type with count 0 carries nothing.
		for range e.Count {
			i := bytes.IndexByte(rest, 0)
			if i < 0 {
				return fail("has an unterminated string")
			}
			rest = rest[i+1:]
			if h.scan -= int64(i + 1); h.scan < 0 {
				return fail("walks more of the data store than the header's entries can share")
			}
		}
		return nil
	default:
		return fail("has a type this reader does not know")
	}
}

// fixedExtent proves Count values of the given width fit in what is left of the
// data store.
func fixedExtent(e Entry, rest []byte, width int, fail func(string) error) error {
	if int64(e.Count)*int64(width) > int64(len(rest)) {
		return fail("runs past the end of the data store")
	}
	return nil
}

// nextHeaderOffset is where the header AFTER this one begins, given whether
// this one is padded.
//
// ⛔ THE ONE RULE IN THIS FORMAT THAT IS ASYMMETRIC. The signature header's data
// store is followed by 0 to 7 bytes of zero padding, so that the header proper
// starts on an 8-byte boundary; the header proper is NOT padded, and the payload
// begins at the byte after its data store.
//
// Measured on this repository's three witnesses: the el7 and el9 packages need
// 4 bytes of padding, and the el5 one needs NONE -- its signature data happened
// to end at 440, already a multiple of 8. So a reader that omits the padding
// altogether opens the el5 package perfectly and fails on the other two, and one
// tested against a single pre-2000 package would ship the bug. That is recorded
// in the ablation table in README.md, because it is the reason the witness set
// spans three build eras rather than being one small file.
func nextHeaderOffset(end int64, padded bool) int64 {
	if !padded {
		return end
	}
	return (end + 7) &^ 7
}

// Has says whether the header carries the tag at all.
func (h *Header) Has(tag uint32) bool {
	_, ok := h.byTag[tag]
	return ok
}

// Lookup returns the index entry for a tag.
func (h *Header) Lookup(tag uint32) (Entry, bool) {
	e, ok := h.byTag[tag]
	return e, ok
}

// String returns the first string stored under tag, or "" if the tag is absent
// or holds something that is not a string.
//
// "" for an absent tag is the right default HERE and would not be everywhere:
// every string tag this package reads is one whose absence and whose emptiness
// mean the same thing to a caller (no summary, no license, no compressor named).
// The one tag where that is false -- PAYLOADCOMPRESSOR, whose absence means gzip
// and not "no compression" -- is read through Has first. See payloadCompressor.
//
// ⛔ It reads the FIRST string and builds nothing else. It used to call Strings and
// take element 0, which allocates a slice of Count strings: 16 bytes each, for a
// header whose store is 256 MiB of NULs, is 4 GiB to return one empty string -- and
// Metadata calls this for fifteen tags. Measured on the old code: a 16 MiB package
// whose NAME was a STRING_ARRAY of 16 Mi empty strings made Metadata allocate
// 268 MB.
func (h *Header) String(tag uint32) string {
	e, ok := h.byTag[tag]
	if !ok || e.Count == 0 {
		return ""
	}
	switch e.Type {
	case TypeString, TypeI18NString, TypeStringArray:
	default:
		return ""
	}
	rest := h.data[e.Offset:]
	// check() proved the terminator is there for the first of Count >= 1 strings.
	return string(rest[:bytes.IndexByte(rest, 0)])
}

// Strings returns every string stored under tag. A STRING or I18NSTRING yields
// at most one; a STRING_ARRAY yields Count of them.
func (h *Header) Strings(tag uint32) []string {
	e, ok := h.byTag[tag]
	// Equivalent by construction: the zero Entry is TypeNull, which the switch refuses.
	if !ok {
		return nil
	}
	switch e.Type {
	case TypeString, TypeI18NString, TypeStringArray:
	default:
		return nil
	}
	rest := h.data[e.Offset:]
	out := make([]string, 0, e.Count)
	for range e.Count {
		i := bytes.IndexByte(rest, 0)
		// check() proved the terminator is there for every one of them.
		out = append(out, string(rest[:i]))
		rest = rest[i+1:]
	}
	return out
}

// Ints returns every integer stored under tag, widened to int64. CHAR and INT8
// count as integers here; BIN does not, because a BIN entry is a digest or a
// blob and reading it as numbers is never what a caller meant.
func (h *Header) Ints(tag uint32) []int64 {
	e, ok := h.byTag[tag]
	// Equivalent by construction: the zero Entry is TypeNull, whose width is 0.
	if !ok {
		return nil
	}
	width := intWidth(e.Type)
	if width == 0 {
		return nil
	}
	rest := h.data[e.Offset:]
	out := make([]int64, 0, e.Count)
	for i := range int(e.Count) {
		out = append(out, decodeInt(rest[i*width:], width))
	}
	return out
}

// Int returns the first integer stored under tag, and whether there was one.
//
// ⛔ Like String it reads the first value and builds no slice: Ints widens every
// value to 8 bytes, so an INT8 entry of 256 Mi values would be 2 GiB to answer
// "what is the epoch".
func (h *Header) Int(tag uint32) (int64, bool) {
	e, ok := h.byTag[tag]
	if !ok || e.Count == 0 {
		return 0, false
	}
	width := intWidth(e.Type)
	if width == 0 {
		return 0, false
	}
	return decodeInt(h.data[e.Offset:], width), true
}

// intWidth is the byte width of an integer type, or 0 for a type that is not one.
// CHAR and INT8 count as integers; BIN does not.
func intWidth(t Type) int {
	switch t {
	case TypeChar, TypeInt8:
		return 1
	case TypeInt16:
		return 2
	case TypeInt32:
		return 4
	case TypeInt64:
		return 8
	}
	return 0
}

// decodeInt reads one big-endian signed value of the given width from the front of
// b, widened to int64.
func decodeInt(b []byte, width int) int64 {
	switch width {
	case 1:
		return int64(int8(b[0]))
	case 2:
		return int64(int16(binary.BigEndian.Uint16(b)))
	case 4:
		return int64(int32(binary.BigEndian.Uint32(b)))
	}
	return int64(binary.BigEndian.Uint64(b))
}

// Bytes returns the raw value stored under a BIN or CHAR tag -- a digest, a
// signature, a blob. The slice aliases the header's own copy of the data store
// and must not be written to.
func (h *Header) Bytes(tag uint32) []byte {
	e, ok := h.byTag[tag]
	// Equivalent by construction: the zero Entry is TypeNull, which the switch refuses.
	if !ok {
		return nil
	}
	switch e.Type {
	case TypeBin, TypeChar, TypeInt8:
		return h.data[e.Offset : int64(e.Offset)+int64(e.Count)]
	default:
		return nil
	}
}
