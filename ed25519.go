package attestix

import (
	"crypto/ed25519"
	"errors"
	"math/big"
)

var (
	ed25519P    = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	ed25519L, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	order8Y, _  = new(big.Int).SetString("2707385501144840649318225287225658788936804267575313519463743609750303402022", 10)
	// smallOrderY holds the y coordinates of the 8 small-order points: 0 and
	// p-1 (orders 4 and 2), 1 (the identity) and the order-8 pair. The x sign
	// bit does not matter, so this covers every encoding of those points.
	smallOrderY = []*big.Int{
		big.NewInt(0), big.NewInt(1), new(big.Int).Sub(ed25519P, big.NewInt(1)),
		order8Y, new(big.Int).Sub(ed25519P, order8Y),
	}
)

func littleEndianInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i, c := range b {
		be[len(b)-1-i] = c
	}
	return new(big.Int).SetBytes(be)
}

// ed25519PointProblem reports why an encoded Ed25519 point (a public key or a
// signature's R) must be refused, or nil. A small-order key signs for nobody,
// since anyone can make signatures that verify under it, and a non-canonical
// encoding (y >= p) aliases another point.
func ed25519PointProblem(enc []byte) error {
	if len(enc) != 32 {
		return errors.New("attestix: Ed25519 point must be 32 bytes")
	}
	y := littleEndianInt(enc)
	y.SetBit(y, 255, 0)
	if y.Cmp(ed25519P) >= 0 {
		return errors.New("attestix: non-canonical Ed25519 point encoding")
	}
	for _, s := range smallOrderY {
		if y.Cmp(s) == 0 {
			return errors.New("attestix: small-order Ed25519 point")
		}
	}
	return nil
}

// verifyEd25519 is strict RFC 8032 verification: it refuses small-order or
// non-canonical A and R and S >= L, then runs crypto/ed25519.Verify, which is
// cofactorless and compares the encoded R.
func verifyEd25519(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	if ed25519PointProblem(pub) != nil || ed25519PointProblem(sig[:32]) != nil ||
		littleEndianInt(sig[32:]).Cmp(ed25519L) >= 0 {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
