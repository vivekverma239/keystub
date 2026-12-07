package dbproxy

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// A small BSON (https://bsonspec.org): enough to read and rewrite the
// command documents the Mongo proxy looks at. Every value keeps its wire
// bytes, so a document read and written again is unchanged.

const (
	btDouble    = 0x01
	btString    = 0x02
	btDocument  = 0x03
	btArray     = 0x04
	btBinary    = 0x05
	btUndefined = 0x06
	btObjectID  = 0x07
	btBool      = 0x08
	btDateTime  = 0x09
	btNull      = 0x0A
	btRegex     = 0x0B
	btDBPointer = 0x0C
	btJS        = 0x0D
	btSymbol    = 0x0E
	btJSScope   = 0x0F
	btInt32     = 0x10
	btTimestamp = 0x11
	btInt64     = 0x12
	btDecimal   = 0x13
	btMinKey    = 0xFF
	btMaxKey    = 0x7F
)

type bsonElem struct {
	key string
	typ byte
	val []byte // the value, as on the wire
}

type bsonDoc []bsonElem

var errBSON = fmt.Errorf("%w: a BSON document isn't valid", ErrProtocol)

var le = binary.LittleEndian

// bsonRead reads the document at the start of b, returning its length.
func bsonRead(b []byte) (bsonDoc, int, error) {
	if len(b) < 5 {
		return nil, 0, errBSON
	}
	n := int(int32(le.Uint32(b)))
	if n < 5 || n > len(b) || b[n-1] != 0 {
		return nil, 0, errBSON
	}
	var d bsonDoc
	rest := b[4 : n-1]
	for len(rest) > 0 {
		typ := rest[0]
		key, after, ok := pgCut(rest[1:])
		if !ok {
			return nil, 0, errBSON
		}
		size, err := bsonValueSize(typ, after)
		if err != nil {
			return nil, 0, err
		}
		d = append(d, bsonElem{key: key, typ: typ, val: after[:size]})
		rest = after[size:]
	}
	return d, n, nil
}

// bsonDecode reads b, which must be exactly one document.
func bsonDecode(b []byte) (bsonDoc, error) {
	d, n, err := bsonRead(b)
	if err == nil && n != len(b) {
		err = errBSON
	}
	return d, err
}

func bsonValueSize(typ byte, b []byte) (int, error) {
	fixed := func(n int) (int, error) {
		if len(b) < n {
			return 0, errBSON
		}
		return n, nil
	}
	length := func() int {
		if len(b) < 4 {
			return -1
		}
		return int(int32(le.Uint32(b)))
	}
	cstring := func(from int) int {
		for i := from; i < len(b); i++ {
			if b[i] == 0 {
				return i + 1
			}
		}
		return -1
	}
	switch typ {
	case btDouble, btDateTime, btTimestamp, btInt64:
		return fixed(8)
	case btInt32:
		return fixed(4)
	case btBool:
		return fixed(1)
	case btObjectID:
		return fixed(12)
	case btDecimal:
		return fixed(16)
	case btUndefined, btNull, btMinKey, btMaxKey:
		return 0, nil
	case btString, btJS, btSymbol, btDBPointer:
		n := length()
		if n < 1 || 4+n > len(b) || b[3+n] != 0 {
			return 0, errBSON
		}
		if typ == btDBPointer {
			n += 12
			if 4+n > len(b) {
				return 0, errBSON
			}
		}
		return 4 + n, nil
	case btDocument, btArray, btJSScope:
		n := length()
		if n < 5 || n > len(b) {
			return 0, errBSON
		}
		return n, nil
	case btBinary:
		n := length()
		if n < 0 || 5+n > len(b) {
			return 0, errBSON
		}
		return 5 + n, nil
	case btRegex:
		i := cstring(0)
		if i < 0 {
			return 0, errBSON
		}
		j := cstring(i)
		if j < 0 {
			return 0, errBSON
		}
		return j, nil
	}
	return 0, fmt.Errorf("%w: unknown BSON type %#x", ErrProtocol, typ)
}

func (d bsonDoc) encode() []byte {
	b := make([]byte, 4, 64)
	for _, e := range d {
		b = append(b, e.typ)
		b = append(append(b, e.key...), 0)
		b = append(b, e.val...)
	}
	b = append(b, 0)
	le.PutUint32(b, uint32(len(b)))
	return b
}

func (d bsonDoc) get(key string) bsonElem {
	for _, e := range d {
		if e.key == key {
			return e
		}
	}
	return bsonElem{}
}

// without is d less the named keys (a copy).
func (d bsonDoc) without(keys ...string) bsonDoc {
	out := make(bsonDoc, 0, len(d))
	for _, e := range d {
		drop := false
		for _, k := range keys {
			if e.key == k {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, e)
		}
	}
	return out
}

func (e bsonElem) str() string {
	if e.typ != btString || len(e.val) < 5 {
		return ""
	}
	return string(e.val[4 : len(e.val)-1])
}

// doc is a document or array value, nil for anything else.
func (e bsonElem) doc() bsonDoc {
	if e.typ != btDocument && e.typ != btArray {
		return nil
	}
	d, _ := bsonDecode(e.val)
	return d
}

func (e bsonElem) bin() []byte {
	if e.typ != btBinary || len(e.val) < 5 {
		return nil
	}
	return e.val[5:]
}

func (e bsonElem) number() (float64, bool) {
	switch e.typ {
	case btDouble:
		return math.Float64frombits(le.Uint64(e.val)), true
	case btInt32:
		return float64(int32(le.Uint32(e.val))), true
	case btInt64:
		return float64(int64(le.Uint64(e.val))), true
	}
	return 0, false
}

// truthy is true for true and for numbers other than zero, as Mongo reads
// ok and isWritablePrimary.
func (e bsonElem) truthy() bool {
	if e.typ == btBool {
		return len(e.val) == 1 && e.val[0] != 0
	}
	f, ok := e.number()
	return ok && f != 0
}

func bStr(k, v string) bsonElem {
	val := le.AppendUint32(nil, uint32(len(v)+1))
	return bsonElem{k, btString, append(append(val, v...), 0)}
}

func bInt32(k string, v int32) bsonElem {
	return bsonElem{k, btInt32, le.AppendUint32(nil, uint32(v))}
}

func bInt64(k string, v int64) bsonElem {
	return bsonElem{k, btInt64, le.AppendUint64(nil, uint64(v))}
}

func bDouble(k string, v float64) bsonElem {
	return bsonElem{k, btDouble, le.AppendUint64(nil, math.Float64bits(v))}
}

func bBool(k string, v bool) bsonElem {
	if v {
		return bsonElem{k, btBool, []byte{1}}
	}
	return bsonElem{k, btBool, []byte{0}}
}

func bNull(k string) bsonElem { return bsonElem{k, btNull, nil} }

// bBin is binary of the generic subtype.
func bBin(k string, data []byte) bsonElem {
	val := le.AppendUint32(nil, uint32(len(data)))
	return bsonElem{k, btBinary, append(append(val, 0), data...)}
}

func bDoc(k string, d bsonDoc) bsonElem { return bsonElem{k, btDocument, d.encode()} }

func bArray(k string, vals ...bsonElem) bsonElem {
	d := make(bsonDoc, len(vals))
	for i, v := range vals {
		v.key = strconv.Itoa(i)
		d[i] = v
	}
	return bsonElem{k, btArray, d.encode()}
}

// bsonJSON writes d as JSON-ish text (shell notation for the types JSON
// lacks), stopping once w holds more than max bytes.
func bsonJSON(w *strings.Builder, d bsonDoc, array bool, max int) {
	open, end := "{", "}"
	if array {
		open, end = "[", "]"
	}
	w.WriteString(open)
	for i, e := range d {
		if w.Len() > max {
			w.WriteString("…")
			return
		}
		if i > 0 {
			w.WriteString(",")
		}
		if !array {
			w.WriteString(strconv.Quote(e.key))
			w.WriteString(":")
		}
		bsonValueJSON(w, e, max)
	}
	w.WriteString(end)
}

func bsonValueJSON(w *strings.Builder, e bsonElem, max int) {
	v := e.val
	switch e.typ {
	case btDouble:
		f := math.Float64frombits(le.Uint64(v))
		switch {
		case math.IsNaN(f):
			w.WriteString("NaN")
		case math.IsInf(f, 0):
			if f < 0 {
				w.WriteString("-")
			}
			w.WriteString("Infinity")
		default:
			w.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
		}
	case btString, btSymbol:
		w.WriteString(strconv.Quote(string(v[4 : len(v)-1])))
	case btDocument, btArray:
		d, err := bsonDecode(v)
		if err != nil {
			w.WriteString("?")
			return
		}
		bsonJSON(w, d, e.typ == btArray, max)
	case btBinary:
		fmt.Fprintf(w, "BinData(%d,%q)", v[4], base64.StdEncoding.EncodeToString(v[5:]))
	case btUndefined:
		w.WriteString("undefined")
	case btObjectID:
		fmt.Fprintf(w, "ObjectId(%q)", hex.EncodeToString(v))
	case btBool:
		w.WriteString(strconv.FormatBool(v[0] != 0))
	case btDateTime:
		t := time.UnixMilli(int64(le.Uint64(v))).UTC()
		fmt.Fprintf(w, "ISODate(%q)", t.Format("2006-01-02T15:04:05.000Z"))
	case btNull:
		w.WriteString("null")
	case btRegex:
		pattern, rest, _ := pgCut(v)
		opts, _, _ := pgCut(rest)
		w.WriteString("/" + pattern + "/" + opts)
	case btDBPointer:
		w.WriteString("DBPointer(…)")
	case btJS:
		fmt.Fprintf(w, "Code(%q)", v[4:len(v)-1])
	case btJSScope:
		w.WriteString("Code(…)")
	case btInt32:
		w.WriteString(strconv.Itoa(int(int32(le.Uint32(v)))))
	case btTimestamp:
		fmt.Fprintf(w, "Timestamp(%d,%d)", le.Uint32(v[4:]), le.Uint32(v))
	case btInt64:
		w.WriteString(strconv.FormatInt(int64(le.Uint64(v)), 10))
	case btDecimal:
		fmt.Fprintf(w, "NumberDecimal(%q)", decimal128String(v))
	case btMinKey:
		w.WriteString("MinKey")
	case btMaxKey:
		w.WriteString("MaxKey")
	default:
		w.WriteString("?")
	}
}

// decimal128String reads an IEEE 754 decimal128 (BID encoding).
func decimal128String(b []byte) string {
	lo, hi := le.Uint64(b[:8]), le.Uint64(b[8:])
	sign := ""
	if hi>>63 == 1 {
		sign = "-"
	}
	coef := new(big.Int)
	var exp int
	if (hi>>61)&3 == 3 {
		switch (hi >> 58) & 0x1F {
		case 0x1E:
			return sign + "Infinity"
		case 0x1F:
			return "NaN"
		}
		exp = int((hi>>47)&0x3FFF) - 6176 // non-canonical: the coefficient is zero
	} else {
		exp = int((hi>>49)&0x3FFF) - 6176
		coef.SetUint64(hi & (1<<49 - 1))
		coef.Lsh(coef, 64)
		coef.Or(coef, new(big.Int).SetUint64(lo))
	}
	s := coef.String()
	switch {
	case exp == 0:
		return sign + s
	case exp < 0 && -exp < len(s):
		return sign + s[:len(s)+exp] + "." + s[len(s)+exp:]
	case exp < 0 && -exp <= len(s)+6:
		return sign + "0." + strings.Repeat("0", -exp-len(s)) + s
	}
	return sign + s + "E" + strconv.Itoa(exp)
}
