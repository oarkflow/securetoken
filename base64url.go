package securetoken

import "encoding/base64"

var rawURLEncoding = base64.RawURLEncoding

func grow(dst []byte, n int) []byte {
	old := len(dst)
	if cap(dst)-old < n {
		nd := make([]byte, old+n)
		copy(nd, dst)
		return nd
	}
	return dst[:old+n]
}

func b64Append(dst, src []byte) []byte {
	n := rawURLEncoding.EncodedLen(len(src))
	old := len(dst)
	dst = grow(dst, n)
	rawURLEncoding.Encode(dst[old:], src)
	return dst
}

func b64DecodeAppend(dst, src []byte) ([]byte, error) {
	n := rawURLEncoding.DecodedLen(len(src))
	old := len(dst)
	dst = grow(dst, n)
	written, err := rawURLEncoding.Decode(dst[old:], src)
	if err != nil {
		return dst[:old], err
	}
	return dst[:old+written], nil
}

func b64DecodeString(s string) ([]byte, error) {
	return rawURLEncoding.DecodeString(s)
}
