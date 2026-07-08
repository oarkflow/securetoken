package securetoken

import "encoding/binary"

var (
	authHeaderBytes   = []byte(AuthHeader)
	publicHeaderBytes = []byte(PublicHeader)
	localHeaderBytes  = []byte(LocalHeader)
	sealHeaderBytes   = []byte(SealHeader)
)

func appendPAE4(dst []byte, a, b, c, d []byte) []byte {
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], 4)
	dst = append(dst, le[:]...)
	binary.LittleEndian.PutUint64(le[:], uint64(len(a)))
	dst = append(dst, le[:]...)
	dst = append(dst, a...)
	binary.LittleEndian.PutUint64(le[:], uint64(len(b)))
	dst = append(dst, le[:]...)
	dst = append(dst, b...)
	binary.LittleEndian.PutUint64(le[:], uint64(len(c)))
	dst = append(dst, le[:]...)
	dst = append(dst, c...)
	binary.LittleEndian.PutUint64(le[:], uint64(len(d)))
	dst = append(dst, le[:]...)
	dst = append(dst, d...)
	return dst
}
