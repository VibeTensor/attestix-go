package attestix

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// DelegationClaims are the UCAN payload claims relevant to verification.
type DelegationClaims struct {
	Iss string   `json:"iss"`
	Aud string   `json:"aud"`
	Sub string   `json:"sub"`
	Iat int64    `json:"iat"`
	Exp int64    `json:"exp"`
	Nbf int64    `json:"nbf"`
	Jti string   `json:"jti"`
	Att []string `json:"att"`
	Prf []string `json:"prf"`
	// Delegator is the agent that granted this token. In a child token it must
	// be the parent's Aud.
	Delegator string `json:"delegator"`

	hasExp bool
}

// parseClaims reads a token payload. Claim names are matched exactly, and a
// claim of the wrong type is an error. Fractions of a second are dropped.
func parseClaims(raw []byte) (DelegationClaims, error) {
	var c DelegationClaims
	doc, err := decodeOrdered(raw)
	if err != nil {
		return c, err
	}
	for name, dst := range map[string]*string{"iss": &c.Iss, "aud": &c.Aud, "sub": &c.Sub, "jti": &c.Jti, "delegator": &c.Delegator} {
		if v, present := doc[name]; present {
			s, ok := v.(string)
			if !ok {
				return c, fmt.Errorf("%s is not a string", name)
			}
			*dst = s
		}
	}
	for name, dst := range map[string]*int64{"iat": &c.Iat, "exp": &c.Exp, "nbf": &c.Nbf} {
		if v, present := doc[name]; present {
			n, _ := v.(json.Number)
			f, err := n.Float64()
			if err != nil {
				return c, fmt.Errorf("%s is not a number", name)
			}
			*dst = int64(math.Max(-1<<62, math.Min(1<<62, f)))
		}
	}
	_, c.hasExp = doc["exp"]
	for name, dst := range map[string]*[]string{"att": &c.Att, "prf": &c.Prf} {
		if v, present := doc[name]; present {
			list, ok := v.([]interface{})
			if !ok {
				return c, fmt.Errorf("%s is not a list", name)
			}
			for _, item := range list {
				s, ok := item.(string)
				if !ok {
					return c, fmt.Errorf("%s holds a value that is not a string", name)
				}
				*dst = append(*dst, s)
			}
		}
	}
	return c, nil
}

// DelegationResult is the structured outcome of verifying a delegation chain.
type DelegationResult struct {
	// ParentSignatureValid is the EdDSA signature verdict for the parent token.
	ParentSignatureValid bool
	// ChildSignatureValid is the EdDSA signature verdict for the child token.
	ChildSignatureValid bool
	// AttenuationIsSubset is true when the child att is a subset of parent att
	// and, above the parent, every token's att is a subset of its parent's.
	AttenuationIsSubset bool
}

// Verify reports the overall delegation verdict: both signatures valid AND the
// child capabilities are a subset of the parent's.
func (r DelegationResult) Verify() bool {
	return r.ParentSignatureValid && r.ChildSignatureValid && r.AttenuationIsSubset
}

// VerifyDelegationChain verifies a two-link UCAN delegation (parent -> child).
// Each token is an EdDSA-signed compact JWT; the signed message is
// base64url(header)."."base64url(payload) (unpadded, per the JWT spec). Only
// alg=EdDSA is accepted; alg:none is rejected.
//
// Both tokens are verified against pub (in Attestix every token in a chain is
// signed by the single server key). At every link up to the root the child att
// MUST be a subset of its parent's att, or the chain is rejected for privilege
// escalation.
//
// When both signatures are valid, a parent that is not in the child's prf, or a
// delegator (in the child or any token above it) that is not the audience of
// the token it was delegated from, is returned as an error.
//
// No time claim is checked: neither exp nor nbf, for any token. Use
// VerifyChainFull, which checks both at every link.
//
// childAtt and parentAtt, when non-nil, are the authoritative capability lists
// to compare; when nil they are taken from the respective token payloads.
func VerifyDelegationChain(childToken, parentToken string, childAtt, parentAtt []string, pub ed25519.PublicKey) (DelegationResult, error) {
	return verifyDelegationChainAt(childToken, parentToken, childAtt, parentAtt, pub, time.Now())
}

func verifyDelegationChainAt(childToken, parentToken string, childAtt, parentAtt []string, pub ed25519.PublicKey, now time.Time) (DelegationResult, error) {
	var res DelegationResult

	childClaims, childSigOK, err := verifyJWT(childToken, pub)
	if err != nil {
		return res, err
	}
	res.ChildSignatureValid = childSigOK

	parentClaims, parentSigOK, err := verifyJWT(parentToken, pub)
	if err != nil {
		return res, err
	}
	res.ParentSignatureValid = parentSigOK

	ancestorsNarrow := true
	if childSigOK && parentSigOK {
		if !slices.Contains(childClaims.Prf, parentToken) {
			return res, errNotInProofChain
		}
		narrows, err := checkLinks(childClaims, pub)
		if err != nil {
			return res, err
		}
		ancestorsNarrow = narrows
	}

	if childAtt == nil {
		childAtt = childClaims.Att
	}
	if parentAtt == nil {
		parentAtt = parentClaims.Att
	}
	res.AttenuationIsSubset = isSubset(childAtt, parentAtt) && ancestorsNarrow

	return res, nil
}

var (
	errNotInProofChain = errors.New("attestix: broken chain: a listed parent is not in the child proof chain")
	errNotAudience     = errors.New("attestix: broken chain: delegator is not the parent's audience")
)

// checkLink requires child to be granted by the agent that received parent.
func checkLink(child, parent DelegationClaims) error {
	if child.Delegator == "" || child.Delegator != parent.Aud {
		return errNotAudience
	}
	return nil
}

// checkLinks applies checkLink to every token embedded above child. It reports
// whether every one of those links also narrows the capabilities.
func checkLinks(child DelegationClaims, pub ed25519.PublicKey) (bool, error) {
	narrows := true
	for _, tok := range child.Prf {
		parent, sigOK, err := verifyJWT(tok, pub)
		if err != nil {
			return false, err
		}
		if !sigOK {
			return false, errors.New("attestix: broken chain: invalid parent signature")
		}
		if err := checkLink(child, parent); err != nil {
			return false, err
		}
		above, err := checkLinks(parent, pub)
		if err != nil {
			return false, err
		}
		narrows = narrows && above && isSubset(child.Att, parent.Att)
	}
	return narrows, nil
}

// VerifyToken verifies a single UCAN JWT signature against pub, returning the
// decoded claims. It rejects any algorithm other than EdDSA. It does not walk
// the prf chain; use VerifyChainFull for recursive verification.
func VerifyToken(token string, pub ed25519.PublicKey) (DelegationClaims, bool, error) {
	return verifyJWT(token, pub)
}

func verifyJWT(token string, pub ed25519.PublicKey) (DelegationClaims, bool, error) {
	var claims DelegationClaims
	if len(pub) != ed25519.PublicKeySize {
		return claims, false, fmt.Errorf("attestix: public key must be %d bytes", ed25519.PublicKeySize)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, false, fmt.Errorf("attestix: malformed JWT (want 3 parts, got %d)", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return claims, false, fmt.Errorf("attestix: decode JWT header: %w", err)
	}
	hdr, err := decodeOrdered(headerBytes)
	if err != nil {
		return claims, false, fmt.Errorf("attestix: parse JWT header: %w", err)
	}
	// Reject alg:none and anything that is not EdDSA.
	if hdr["alg"] != "EdDSA" {
		return claims, false, nil
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, false, fmt.Errorf("attestix: decode JWT payload: %w", err)
	}
	if claims, err = parseClaims(payloadBytes); err != nil {
		return claims, false, fmt.Errorf("attestix: parse JWT payload: %w", err)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, false, fmt.Errorf("attestix: decode JWT signature: %w", err)
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	ok := ed25519.Verify(pub, signingInput, sig)
	return claims, ok, nil
}

// ClockToleranceSeconds is how far a not-before time (a token's nbf, a
// credential's issuanceDate or validFrom) may be ahead of the verifier clock
// and still be accepted, so small clock drift between issuer and verifier does
// not reject fresh evidence. Expiry has no tolerance.
const ClockToleranceSeconds = 60

// VerifyChainFull recursively verifies a UCAN token and its entire prf ancestor
// chain against pub: every token's EdDSA signature must verify, none may be
// expired (exp claim, compared against now) or not yet valid (nbf more than
// ClockToleranceSeconds later than now), and the chain must contain no
// cycles (a repeated jti). Capability attenuation is asserted at each link:
// each token's att must be a subset of every parent it references in prf, and
// its delegator must be that parent's audience (otherwise an error is returned).
func VerifyChainFull(token string, pub ed25519.PublicKey, now time.Time) (bool, error) {
	seen := map[string]bool{}
	return verifyChainRec(token, pub, now, seen)
}

func verifyChainRec(token string, pub ed25519.PublicKey, now time.Time, seen map[string]bool) (bool, error) {
	claims, sigOK, err := verifyJWT(token, pub)
	if err != nil {
		return false, err
	}
	if !sigOK {
		return false, nil
	}
	if claims.Jti != "" {
		if seen[claims.Jti] {
			return false, nil // cycle
		}
		seen[claims.Jti] = true
		defer delete(seen, claims.Jti)
	}
	if claims.hasExp && now.Unix() >= claims.Exp {
		return false, nil // expired
	}
	if claims.Nbf > now.Unix()+ClockToleranceSeconds {
		return false, nil // not yet valid
	}
	for _, parentTok := range claims.Prf {
		parentClaims, parentSigOK, err := verifyJWT(parentTok, pub)
		if err != nil {
			return false, err
		}
		if !parentSigOK {
			return false, nil
		}
		if err := checkLink(claims, parentClaims); err != nil {
			return false, err
		}
		// Attenuation: this token's att must be a subset of the parent's.
		if !isSubset(claims.Att, parentClaims.Att) {
			return false, nil
		}
		ok, err := verifyChainRec(parentTok, pub, now, seen)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func isSubset(child, parent []string) bool {
	set := make(map[string]struct{}, len(parent))
	for _, p := range parent {
		set[p] = struct{}{}
	}
	for _, c := range child {
		if _, ok := set[c]; !ok {
			return false
		}
	}
	return true
}
