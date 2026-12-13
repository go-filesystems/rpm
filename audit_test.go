// SPDX-License-Identifier: BSD-3-Clause

package rpm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/go-filesystems/interface"
)

// The 2026-12-11 audit (RPM-1, and the missing compile-time assertion).

// Compile-time: *FS is a Filesystem and an Opener. Without these a signature drift
// breaks callers, not this package.
var (
	_ filesystem.Filesystem = (*FS)(nil)
	_ filesystem.Opener     = (*FS)(nil)
)

// TestAnEntryOverTheValueCeilingIsRefusedBomb: Ints widens an INT8 value to 8
// bytes and Strings builds 16 bytes per empty string, so an entry whose Count is
// large amplifies the header 8x to 16x on ONE accessor call. The entry is refused
// at parse time, before any accessor can run, and the refusal costs nothing.
func TestAnEntryOverTheValueCeilingIsRefusedBomb(t *testing.T) {
	for _, typ := range []Type{TypeInt8, TypeChar, TypeInt16, TypeInt32, TypeInt64, TypeStringArray} {
		n := uint32(maxValues + 1)
		store := make([]byte, int(n)*8) // enough for every type, so only the count can refuse it
		pkg := assemble(rawHeader([]Entry{{Tag: 5000, Type: typ, Count: n}}, store))
		var err error
		got := allocated(func() { _, err = Metadata(bytes.NewReader(pkg), int64(len(pkg))) })
		if !errors.Is(err, ErrTooLarge) || errors.Is(err, ErrCorrupt) {
			t.Errorf("type %d, %d values: %v, want ErrTooLarge and not ErrCorrupt", typ, n, err)
		}
		// Reading the header body is the only allocation: no accessor-sized slice.
		if got > 2*uint64(len(store)) {
			t.Errorf("type %d: refusing it allocated %d bytes for a %d-byte store", typ, got, len(store))
		}
	}
}

// TestACorruptEntryOverTheCeilingIsStillCorrupt: the ceiling declines a well-formed
// entry; a malformed one stays ErrCorrupt whatever its count.
func TestACorruptEntryOverTheCeilingIsStillCorrupt(t *testing.T) {
	n := uint32(maxValues + 1)
	for name, c := range map[string]struct {
		e     Entry
		store []byte
	}{
		"int32 past a 16-byte store": {Entry{Tag: 5000, Type: TypeInt32, Count: n}, make([]byte, 16)},
		"unknown type 99":            {Entry{Tag: 5000, Type: 99, Count: n}, make([]byte, 16)},
		"unterminated string array":  {Entry{Tag: 5000, Type: TypeStringArray, Count: n}, []byte("abc")},
	} {
		pkg := assemble(rawHeader([]Entry{c.e}, c.store))
		_, err := Metadata(bytes.NewReader(pkg), int64(len(pkg)))
		if !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v, want ErrCorrupt and not ErrTooLarge", name, err)
		}
	}
}

// TestTheValueCeilingIsExact: maxValues values pass, and the accessors then build
// at most 16 MiB; one more is refused. BIN is exempt because Bytes builds nothing.
func TestTheValueCeilingIsExact(t *testing.T) {
	store := make([]byte, maxValues+1)
	ok := assemble(rawHeader([]Entry{
		{Tag: 5000, Type: TypeInt8, Count: maxValues},
		{Tag: 5001, Type: TypeBin, Count: maxValues + 1},
	}, store))
	m, err := Metadata(bytes.NewReader(ok), int64(len(ok)))
	if err != nil {
		t.Fatalf("exactly maxValues values: %v", err)
	}
	var vs []int64
	if got := allocated(func() { vs = m.Header.Ints(5000) }); got > 8*maxValues+1<<16 {
		t.Errorf("Ints of maxValues values allocated %d bytes, want <= %d", got, 8*maxValues+1<<16)
	}
	if len(vs) != maxValues {
		t.Errorf("Ints returned %d values", len(vs))
	}
	if b := m.Header.Bytes(5001); len(b) != maxValues+1 {
		t.Errorf("Bytes returned %d bytes: BIN must be exempt from the ceiling", len(b))
	}
	over := assemble(rawHeader([]Entry{{Tag: 5000, Type: TypeInt8, Count: maxValues + 1}}, store))
	if _, err := Metadata(bytes.NewReader(over), int64(len(over))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("maxValues+1 values: %v, want ErrTooLarge", err)
	}
}

// TestAZeroCountStringIsEmptyAndAbsentTagsAnswerNothing: a string entry with Count 0
// carries no NUL to find, so String must not look for one.
func TestAZeroCountStringIsEmptyAndAbsentTagsAnswerNothing(t *testing.T) {
	// The store is "ab" with no terminator; the entry counts zero strings.
	pkg := assemble(rawHeader([]Entry{{Tag: 5000, Type: TypeString, Count: 0}}, []byte("ab")))
	m, err := Metadata(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		t.Fatal(err)
	}
	h := m.Header
	if got := h.String(5000); got != "" {
		t.Errorf("String of a zero-count entry = %q", got)
	}
	if got := h.String(9999); got != "" {
		t.Errorf("String of an absent tag = %q", got)
	}
	if got := h.Ints(9999); got != nil {
		t.Errorf("Ints of an absent tag = %v", got)
	}
	if got := h.Strings(9999); got != nil {
		t.Errorf("Strings of an absent tag = %v", got)
	}
	if got := h.Bytes(9999); got != nil {
		t.Errorf("Bytes of an absent tag = %v", got)
	}
}

// TestAnAbsentTagCostsNothing: asking for a tag the header does not hold answers
// before any slice is made.
func TestAnAbsentTagCostsNothing(t *testing.T) {
	pkg := assemble(rawHeader([]Entry{{Tag: 5000, Type: TypeInt32, Count: 1}}, []byte{0, 0, 0, 7}))
	m, err := Metadata(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		t.Fatal(err)
	}
	h := m.Header
	for name, fn := range map[string]func(){
		"Strings": func() { _ = h.Strings(9999) },
		"Ints":    func() { _ = h.Ints(9999) },
		"Bytes":   func() { _ = h.Bytes(9999) },
	} {
		if n := testing.AllocsPerRun(100, fn); n != 0 {
			t.Errorf("%s of an absent tag allocated %v times", name, n)
		}
	}
	if got := h.Ints(5000); len(got) != 1 || got[0] != 7 {
		t.Errorf("Ints of a present tag = %v", got)
	}
}

// failingReader serves its first n bytes and then reports a read error, whatever
// size the caller was told.
type failingReader struct {
	data []byte
	n    int
}

func (r *failingReader) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > int64(r.n) {
		return 0, errors.New("device unplugged")
	}
	return copy(p, r.data[off:]), nil
}

// erringReader answers the prefix read in full AND with an error, as io.ReaderAt
// allows: the error must win, because the bytes are not to be trusted. Every other
// read succeeds, so only the prefix check can refuse.
type erringReader struct{ data []byte }

func (r *erringReader) ReadAt(p []byte, off int64) (int, error) {
	n := copy(p, r.data[off:])
	if len(p) == headerPrefix {
		return n, errors.New("device unplugged")
	}
	return n, nil
}

// TestAReadErrorIsReportedNotParsedOver: an I/O error on the prefix or on the body
// of a header is an error, not a header of zeros.
func TestAReadErrorIsReportedNotParsedOver(t *testing.T) {
	h := buildHeader(1, []indexed{str(TagName, "pkg")})
	size := int64(len(h))
	for _, n := range []int{0, headerPrefix} {
		_, err := readHeader(&failingReader{data: h, n: n}, size, 0, "test")
		if err == nil {
			t.Errorf("a reader failing after %d bytes: no error", n)
		}
	}
	// The error wins over bytes that came with it, on the prefix read.
	if _, err := readHeader(&erringReader{data: h}, size, 0, "test"); err == nil || errors.Is(err, ErrCorrupt) {
		t.Errorf("a prefix read that errs with its bytes: %v, want the read error", err)
	}
	if _, err := readHeader(&failingReader{data: h, n: len(h)}, size, 0, "test"); err != nil {
		t.Errorf("a reader that holds the whole header: %v", err)
	}
}

// FuzzReadHeader parses an arbitrary header and runs every accessor on every entry
// it accepted: they are total by construction and bounded by maxValues.
func FuzzReadHeader(f *testing.F) {
	f.Add(buildHeader(1, []indexed{str(TagName, "p"), strArray(5000, "a", "b"), int32Tag(5001, 1, 2)}))
	f.Add(rawHeader([]Entry{{Tag: 5000, Type: TypeInt8, Count: maxValues + 1}}, make([]byte, maxValues+1)))
	f.Add(rawHeader([]Entry{{Tag: 5000, Type: TypeStringArray, Count: 3}}, []byte{0, 0, 0}))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := readHeader(bytes.NewReader(b), int64(len(b)), 0, "fuzz")
		if err != nil {
			return
		}
		for _, e := range h.Entries {
			if n := len(h.Strings(e.Tag)); n > maxValues {
				t.Fatalf("Strings(%d) built %d strings", e.Tag, n)
			}
			if n := len(h.Ints(e.Tag)); n > maxValues {
				t.Fatalf("Ints(%d) built %d values", e.Tag, n)
			}
			_ = h.String(e.Tag)
			_, _ = h.Int(e.Tag)
			_ = h.Bytes(e.Tag)
		}
	})
}
