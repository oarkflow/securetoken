package pae

import (
	"encoding/binary"
	"io"
)

// Encode implements PASETO-style pre-authentication encoding. It binds every
// cryptographic operation to its protocol header, payload/footer, and optional
// implicit assertion without ambiguity.
func Encode(pieces ...[]byte) []byte {
	n := 8
	for _, p := range pieces {
		n += 8 + len(p)
	}
	out := make([]byte, n)
	binary.LittleEndian.PutUint64(out[:8], uint64(len(pieces)))
	off := 8
	for _, p := range pieces {
		binary.LittleEndian.PutUint64(out[off:off+8], uint64(len(p)))
		off += 8
		copy(out[off:off+len(p)], p)
		off += len(p)
	}
	return out
}

func Write(w io.Writer, pieces ...[]byte) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(len(pieces)))
	_, _ = w.Write(b[:])
	for _, p := range pieces {
		binary.LittleEndian.PutUint64(b[:], uint64(len(p)))
		_, _ = w.Write(b[:])
		_, _ = w.Write(p)
	}
}
