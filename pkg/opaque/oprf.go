package opaque

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

var (
	ErrInvalidPoint = errors.New("opaque: invalid elliptic curve point")
	ErrZeroScalar   = errors.New("opaque: scalar cannot be zero")
)

// hashToGroup maps an arbitrary password to a valid curve point on NIST P-256
// using Try-and-Increment with domain separation.
func hashToGroup(data []byte) (*big.Int, *big.Int) {
	curve := elliptic.P256()
	params := curve.Params()
	var counter uint32
	for {
		h := sha256.New()
		h.Write([]byte("OPAQUE-P256-HASH-TO-GROUP-v1"))
		h.Write(data)
		h.Write([]byte{byte(counter >> 24), byte(counter >> 16), byte(counter >> 8), byte(counter)})
		x := new(big.Int).SetBytes(h.Sum(nil))
		x.Mod(x, params.P)

		// y^2 = x^3 - 3x + b mod P
		x3 := new(big.Int).Mul(x, x)
		x3.Mul(x3, x)
		threeX := new(big.Int).Mul(big.NewInt(3), x)
		x3.Sub(x3, threeX)
		x3.Add(x3, params.B)
		x3.Mod(x3, params.P)

		y := new(big.Int).ModSqrt(x3, params.P)
		if y != nil && curve.IsOnCurve(x, y) {
			return x, y
		}
		counter++
	}
}

// blind maps the password to a curve point and multiplies it by a random secret scalar r.
func blind(password []byte) (blindedX, blindedY, r *big.Int, err error) {
	curve := elliptic.P256()
	params := curve.Params()

	for {
		r, err = rand.Int(rand.Reader, params.N)
		if err != nil {
			return nil, nil, nil, err
		}
		if r.Sign() > 0 {
			break
		}
	}

	px, py := hashToGroup(password)
	bx, by := curve.ScalarMult(px, py, r.Bytes())
	return bx, by, r, nil
}

// evaluate computes beta = k * alpha where k is the server's secret OPRF scalar.
func evaluate(alphaX, alphaY, k *big.Int) (betaX, betaY *big.Int, err error) {
	curve := elliptic.P256()
	if !curve.IsOnCurve(alphaX, alphaY) {
		return nil, nil, ErrInvalidPoint
	}
	if k.Sign() <= 0 {
		return nil, nil, ErrZeroScalar
	}
	bx, by := curve.ScalarMult(alphaX, alphaY, k.Bytes())
	return bx, by, nil
}

// unblind computes N = r^(-1) * beta = k * HashToGroup(password).
func unblind(betaX, betaY, r *big.Int) (nx, ny *big.Int, err error) {
	curve := elliptic.P256()
	if !curve.IsOnCurve(betaX, betaY) {
		return nil, nil, ErrInvalidPoint
	}
	params := curve.Params()
	rInv := new(big.Int).ModInverse(r, params.N)
	if rInv == nil {
		return nil, nil, ErrZeroScalar
	}
	nx, ny = curve.ScalarMult(betaX, betaY, rInv.Bytes())
	return nx, ny, nil
}

// finalizeOPRF extracts the pseudorandom output from password and unblinded point.
func finalizeOPRF(password []byte, nx, ny *big.Int) []byte {
	h := sha256.New()
	h.Write([]byte("OPAQUE-OPRF-OUTPUT-v1"))
	h.Write(password)
	h.Write(nx.Bytes())
	h.Write(ny.Bytes())
	return h.Sum(nil)
}

// deriveKeysFromOPRF derives the randomized password key (rwd) and envelope key.
func deriveKeysFromOPRF(oprfOutput []byte) (rwd [32]byte, envelopeKey [32]byte, maskingKey [32]byte, err error) {
	kdf := hkdf.New(sha256.New, oprfOutput, nil, []byte("OPAQUE-RWD-KEY-DERIVATION-v1"))
	if _, err = kdf.Read(rwd[:]); err != nil {
		return
	}

	envKdf := hkdf.New(sha256.New, rwd[:], nil, []byte("OPAQUE-ENVELOPE-KEY-v1"))
	if _, err = envKdf.Read(envelopeKey[:]); err != nil {
		return
	}

	maskKdf := hkdf.New(sha256.New, rwd[:], nil, []byte("OPAQUE-MASKING-KEY-v1"))
	if _, err = maskKdf.Read(maskingKey[:]); err != nil {
		return
	}

	return rwd, envelopeKey, maskingKey, nil
}

